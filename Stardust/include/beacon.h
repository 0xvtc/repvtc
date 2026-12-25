#ifndef STARDUST_BEACON_H
#define STARDUST_BEACON_H

#include <common.h>

#define BEACON_IMP_SLOTS 64

struct BeaconCtx {
    char*     output;
    uint32_t  output_max;
    uint32_t  output_len;

    // __imp_ slots must live within ±2GB of BOF code (REL32).
    // They are placed inside the BOF image allocation.
    uintptr_t* bof_imp_slots;
    uint32_t   bof_imp_next;
};

struct datap {
    char* original;
    char* buffer;
    int   length;
    int   size;
};

namespace stardust {
    auto declfn beacon_ctx() -> BeaconCtx*;
    auto declfn beacon_append(const char* data, uint32_t len) -> void;
}

extern "C" {
    auto declfn BeaconDataParse(datap* parser, char* buffer, int size) -> void;
    auto declfn BeaconDataInt(datap* parser) -> int;
    auto declfn BeaconDataShort(datap* parser) -> short;
    auto declfn BeaconDataLength(datap* parser) -> int;
    auto declfn BeaconDataExtract(datap* parser, int* size) -> char*;
    auto declfn BeaconDataPtr(datap* parser, int size) -> char*;
    auto declfn BeaconOutput(int type, char* data, int len) -> void;
    auto declfn BeaconPrintf(int type, const char* fmt, ...) -> void;
}

#endif // STARDUST_BEACON_H