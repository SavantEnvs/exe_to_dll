int table[4] = {1, 2, 3, 4};
int *ptrs[2] = {&table[0], &table[3]};
int start(void) { return *ptrs[0] + *ptrs[1]; }
