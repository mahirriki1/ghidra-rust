/* Local, cooperative Linux debugger fixture. */
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

static __attribute__((noinline)) void pause_here(void) {
    raise(SIGTRAP);
}

static __attribute__((noinline)) int inspect_here(int value) {
    return value + 1;
}

static __attribute__((noinline)) int watch_here(volatile unsigned char *byte) {
    *byte = 7;
    return *byte;
}

static void *worker(void *unused) {
    (void)unused;
    volatile int value = inspect_here(41);
    value = inspect_here(value);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "policies") == 0) {
        volatile unsigned char byte = 0;
        int value = inspect_here(41);
        value = inspect_here(value);
        value = inspect_here(value);
        return watch_here(&byte) + value;
    }
    if (argc == 2 && strcmp(argv[1], "threads") == 0) {
        pthread_t thread;
        if (pthread_create(&thread, NULL, worker, NULL)) return 4;
        return pthread_join(thread, NULL);
    }
    if (argc == 2 && strcmp(argv[1], "attach") == 0) {
        /* Only the test harness and its descendants may trace this child. */
        if (prctl(PR_SET_PTRACER, getppid(), 0, 0, 0) != 0) return 1;
        puts("ready");
        fflush(stdout);
        return getchar() == 'q' ? 0 : 2;
    }
    if (!getenv("FIXTURE_VALUE") || access("marker", F_OK) != 0) return 3;
    puts(getenv("FIXTURE_VALUE"));
    pause_here();
    return 42;
}
