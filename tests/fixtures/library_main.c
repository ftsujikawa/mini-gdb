#include "library_types.h"
#include <stdio.h>

Record other = {9, {44, 55, 66}, NULL};
Record root = {7, {11, 22, 33}, &other};
const volatile int qualified = 19;
signed char signed_byte = -5;

int main(void)
{
    int same = 10;
    int total = inspect_record(&root, same / 2);
    printf("library total=%d main=%d qualified=%d signed=%d\n",
           total, same, qualified, signed_byte);
    return 0;
}
