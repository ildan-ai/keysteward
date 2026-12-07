/*
 * ks-launch: the one native process a key broker trusts to name an interpreter-run tool.
 *
 * A tool's first line is `#!<path to this file>`, so the kernel runs this with the
 * tool's path as argument one; a native tool is named the same way on the command line
 * (`ks-launch /path/to/tool arguments`). It resolves and holds that file at descriptor 9,
 * then forks and waits on `ks-python -I <resolved path> <arguments>`, or on the
 * held descriptor itself when the file is an ELF executable. It never executes anything else and
 * never runs the tool's code in its own process, so what the broker reads about it (its
 * executable, its held file, its argument vector) is kernel fact that no other process
 * can rewrite while Yama stands at level 2.
 *
 * Keep it under 220 lines: it is reviewed as security code.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

#define SCRIPT_FD 9
#define REFUSED_EXIT 126

/* One list with the broker's own: tests/test_launcher_native.py compares them. */
static const char *const REFUSED_NAMES[] = {
    "PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME", "PYTHONINSPECT", "NODE_OPTIONS",
    "PYTHONUSERBASE", "BASH_ENV", "PERL5OPT", "RUBYOPT", "RUBYLIB", "PERL5LIB",
    "NODE_PATH", "PERLLIB", "PERL5DB", "PERL5DB_THREADED", "SHELLOPTS", "BASHOPTS",
    "PS4", "ENV", "FPATH", "ZDOTDIR", "GEM_PATH", "GEM_HOME", "GEM_SPEC_CACHE",
    "RUBYGEMS_GEMDEPS", "BUNDLE_GEMFILE", "BUNDLE_PATH", "NODE_COMPILE_CACHE",
    "GLIBC_TUNABLES", "GCONV_PATH", "LOCPATH", "NLSPATH",
};
static const char *const REFUSED_PREFIXES[] = {"DYLD_", "LD_", "BASH_FUNC_"};
/* Any other PYTHON* name is refused too, except these two, which never change what loads. */
static const char *const PYTHON_ALLOWED[] = {"PYTHONUNBUFFERED", "PYTHONDONTWRITEBYTECODE"};

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

static volatile sig_atomic_t child_pid;

static void refuse(const char *message, const char *detail) {
    fprintf(stderr, "ks-launch: %s%s%s\n", message, detail ? ": " : "", detail ? detail : "");
    _exit(REFUSED_EXIT);
}

static int in_list(const char *name, size_t length, const char *const *list, size_t count) {
    for (size_t i = 0; i < count; i++)
        if (strlen(list[i]) == length && strncmp(list[i], name, length) == 0) return 1;
    return 0;
}

static int refused_name(const char *name, size_t length) {
    if (in_list(name, length, REFUSED_NAMES, COUNT(REFUSED_NAMES))) return 1;
    for (size_t i = 0; i < COUNT(REFUSED_PREFIXES); i++)
        if (strncmp(name, REFUSED_PREFIXES[i], strlen(REFUSED_PREFIXES[i])) == 0) return 1;
    return strncmp(name, "PYTHON", 6) == 0 &&
           !in_list(name, length, PYTHON_ALLOWED, COUNT(PYTHON_ALLOWED));
}

static void check_environment(void) {
    for (char **entry = environ; entry != NULL && *entry != NULL; entry++) {
        const char *equals = strchr(*entry, '=');
        size_t length = equals ? (size_t)(equals - *entry) : strlen(*entry);
        if (refused_name(*entry, length)) refuse("refused, the environment holds a name that loads code", NULL);
    }
}

/* A child that was forked before this process took over its parent's pid would sit under the
 * launcher beside the real one and could be taken for it. Any live child, of any kind (__WALL
 * counts the ones a plain wait skips), is a refusal. With none, no descendant exists to be
 * handed over later by a subreaper flag that survived exec. */
static void refuse_inherited_children(void) {
    int status;
    pid_t found;
    while ((found = waitpid(-1, &status, WNOHANG | __WALL)) > 0) {}
    if (found == 0 || errno != ECHILD) refuse("refused, it already has a child", NULL);
}

/* Opens the resolved script read-only and places it at descriptor 9, whatever was there. */
static void hold_script(const char *resolved) {
    struct stat info;
    if (stat(resolved, &info) != 0 || !S_ISREG(info.st_mode)) refuse("not a regular file", resolved);
    int fd = open(resolved, O_RDONLY | O_CLOEXEC);
    if (fd < 0) refuse("cannot open", resolved);
    if (fd != SCRIPT_FD) {
        if (dup3(fd, SCRIPT_FD, O_CLOEXEC) < 0) refuse("cannot hold the script", NULL);
        close(fd);
    }
}

/* An ELF executable runs as itself; any other file is a script for the interpreter. */
static int holds_elf(void) {
    char magic[4];
    return pread(SCRIPT_FD, magic, sizeof(magic), 0) == (ssize_t)sizeof(magic) &&
           memcmp(magic, "\177ELF", sizeof(magic)) == 0;
}

/* The interpreter named by the link `ks-python` that sits beside this executable's real file. */
static void find_interpreter(char *interpreter, size_t size) {
    char self[PATH_MAX];
    ssize_t length = readlink("/proc/self/exe", self, sizeof(self) - 1);
    if (length <= 0) refuse("cannot read its own executable", NULL);
    self[length] = '\0';
    char *slash = strrchr(self, '/');
    if (slash == NULL || (size_t)(slash - self) + sizeof("/ks-python") >= sizeof(self))
        refuse("its own path is not usable", NULL);
    strcpy(slash + 1, "ks-python");
    length = readlink(self, interpreter, size - 1);
    if (length <= 0) refuse("the ks-python link is missing", self);
    interpreter[length] = '\0';
    if (interpreter[0] != '/') refuse("the ks-python link must name an absolute path", self);
}

static void forward(int signal_number) {
    if (child_pid > 0) kill(child_pid, signal_number);
}

static void ignore_here(int signal_number) {
    (void)signal_number;
}

static void install_handlers(void) {
    /* An inherited ignored SIGCHLD would auto-reap the child and hide its status. */
    signal(SIGCHLD, SIG_DFL);
    static const int terminal_signals[] = {SIGINT, SIGQUIT, SIGHUP};
    static const int forwarded[] = {SIGTERM, SIGUSR1, SIGUSR2};
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    sigemptyset(&action.sa_mask);
    /* The terminal already delivers these to the whole foreground group, so the child
     * gets exactly one. A handler, not SIG_IGN: a handler resets at exec, an ignore stays. */
    action.sa_handler = ignore_here;
    for (size_t i = 0; i < COUNT(terminal_signals); i++) sigaction(terminal_signals[i], &action, NULL);
    action.sa_handler = forward;
    for (size_t i = 0; i < COUNT(forwarded); i++) sigaction(forwarded[i], &action, NULL);
}

static void run_child(pid_t parent, const char *interpreter, const char *resolved, int native, int argc, char **argv) {
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0) _exit(REFUSED_EXIT);
    if (getppid() != parent) _exit(REFUSED_EXIT);
    char **arguments = calloc((size_t)argc + 2, sizeof(char *));
    if (arguments == NULL) _exit(REFUSED_EXIT);
    const char *program = native ? resolved : interpreter;
    int shift = native ? -1 : 1;
    arguments[0] = (char *)program;
    if (!native) {
        arguments[1] = "-I";
        arguments[2] = (char *)resolved;
    }
    for (int i = 2; i < argc; i++) arguments[i + shift] = argv[i];
    /* A native tool runs from the held descriptor, so a path swapped after the hold changes nothing. */
    if (native) fexecve(SCRIPT_FD, arguments, environ);
    else execv(program, arguments);
    fprintf(stderr, "ks-launch: cannot run %s: %s\n", program, strerror(errno));
    _exit(REFUSED_EXIT);
}

/* The launcher exits with the child's status, or dies of the signal the child died of. */
static int finish(int status) {
    if (!WIFSIGNALED(status)) return WEXITSTATUS(status);
    signal(WTERMSIG(status), SIG_DFL);
    sigset_t open_all;
    sigemptyset(&open_all);
    sigprocmask(SIG_SETMASK, &open_all, NULL);
    raise(WTERMSIG(status));
    return 128 + WTERMSIG(status);
}

int main(int argc, char **argv) {
    char resolved[PATH_MAX], interpreter[PATH_MAX];
    if (argc < 2) refuse("usage: ks-launch SCRIPT [ARGUMENTS]", NULL);
    check_environment();
    refuse_inherited_children();
    if (realpath(argv[1], resolved) == NULL) refuse("the script path does not resolve", argv[1]);
    hold_script(resolved);
    int native = holds_elf();
    find_interpreter(interpreter, sizeof(interpreter));
    /* Blocked before the handlers exist, so a signal that arrives early waits until
     * the child's pid is known and is then forwarded, never dropped. */
    sigset_t forwarded_set, before;
    sigemptyset(&forwarded_set);
    sigaddset(&forwarded_set, SIGTERM);
    sigaddset(&forwarded_set, SIGUSR1);
    sigaddset(&forwarded_set, SIGUSR2);
    sigprocmask(SIG_BLOCK, &forwarded_set, &before);
    install_handlers();
    pid_t parent = getpid();
    pid_t pid = fork();
    if (pid < 0) refuse("cannot fork", NULL);
    if (pid == 0) {
        sigprocmask(SIG_SETMASK, &before, NULL);
        run_child(parent, interpreter, resolved, native, argc, argv);
    }
    child_pid = pid;
    /* Unblocked whatever the caller left blocked: a launcher that cannot see
     * these signals cannot forward them. */
    sigprocmask(SIG_UNBLOCK, &forwarded_set, NULL);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0)
        if (errno != EINTR) return 1;
    return finish(status);
}
