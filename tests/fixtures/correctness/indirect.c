/* Linked separately so optimization cannot change the caller's joins. */
unsigned increment(unsigned value) { return value + 1; }
unsigned decrement(unsigned value) { return value - 1; }
