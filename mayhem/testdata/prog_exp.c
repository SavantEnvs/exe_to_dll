int table[4] = {1, 2, 3, 4};
int *ptrs[2] = {&table[0], &table[3]};
__declspec(dllexport) int helper(int x) { return x + table[1]; }
int start(void) { return *ptrs[0] + *ptrs[1] + helper(1); }
