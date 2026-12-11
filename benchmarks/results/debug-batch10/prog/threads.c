/* Threads, a watched global and a value the debugger writes: three worker
   threads call worker_step(id) with id 1, 2, 3; main then stores 42 into
   `watched`; the exit code is hits[1] + hits[2] + hits[3] + bias = 6 +
   bias (bias is 0 unless the debugger writes it). */
#include <pthread.h>

volatile long hits[4];
volatile long watched;
volatile long bias;

__attribute__((noinline)) long worker_step(long id) {
    hits[id] += id;
    return hits[id];
}

static void *worker(void *arg) {
    worker_step((long)arg);
    return 0;
}

int main(void) {
    pthread_t threads[3];
    for (long i = 1; i <= 3; i++) {
        pthread_create(&threads[i - 1], 0, worker, (void *)i);
    }
    for (int i = 0; i < 3; i++) {
        pthread_join(threads[i], 0);
    }
    watched = 42;
    return (int)(hits[1] + hits[2] + hits[3] + bias);
}
