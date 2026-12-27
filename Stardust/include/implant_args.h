#ifndef STARDUST_IMPLANT_ARGS_H
#define STARDUST_IMPLANT_ARGS_H

#include <stdint.h>

struct ImplantArgs {
    const void* bof_data;        // COFF object bytes
    uint32_t    bof_size;
    const void* bof_args_data;   // Beacon-packed arguments
    uint32_t    bof_args_size;
    char*       output;          // output buffer (owned by stomper)
    uint32_t    output_max;
    uint32_t    output_len;      // filled by module
    uint32_t    exit_code;       // filled by module
};

#endif // STARDUST_IMPLANT_ARGS_H