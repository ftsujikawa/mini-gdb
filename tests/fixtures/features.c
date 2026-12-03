#include <stdio.h>

unsigned char bytes[16] = {0, 1, 127, 128, 255, 65, 66, 67,
                          8, 9, 10, 11, 12, 13, 14, 15};
int numbers[4] = {-1, -2147483647 - 1, 42, 2147483647};
unsigned char block[1024] = {0};

int probe(int iteration)
{
    int result = iteration + 1;
    return result;
}

int main(int argc, char **argv)
{
    printf("argc=%d\n", argc);
    for (int i = 1; i < argc; i++)
        printf("argv[%d]=<%s>\n", i, argv[i]);
    int total = 0;
    for (int i = 0; i < 5; i++)
        total += probe(i);
    printf("total=%d\n", total);
    return 0;
}
