#ifndef LIBRARY_TYPES_H
#define LIBRARY_TYPES_H

typedef struct Record {
    int value;
    int items[3];
    struct Record *next;
} Record;

extern Record root;
extern const volatile int qualified;
extern signed char signed_byte;
int inspect_record(Record *record, int input);

#endif
