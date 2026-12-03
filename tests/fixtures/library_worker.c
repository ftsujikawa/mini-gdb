#include "library_types.h"

int inspect_record(Record *record, int input)
{
    int same = input + 1;
    return record->value + record->items[1] + same;
}
