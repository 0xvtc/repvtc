#include <common.h>
#include <memory.h>
#include <beacon.h>

using namespace stardust;

namespace {

constexpr uint32_t COFF_SYMBOL_SIZE = 18;
constexpr uint32_t COFF_RELOC_SIZE  = 10;

auto declfn cstr_len( const char* s ) -> uint32_t {
    uint32_t n = 0;
    while ( s[ n ] ) { n++; }
    return n;
}

auto declfn cstr_eq( const char* a, const char* b ) -> bool {
    while ( *a && *b ) {
        if ( *a != *b ) { return false; }
        a++; b++;
    }
    return *a == *b;
}

auto declfn symbol_name(
    const uint8_t*            bof,
    const IMAGE_FILE_HEADER*  hdr,
    const IMAGE_SYMBOL*       sym,
    char*                     out,
    uint32_t                  out_max
) -> uint32_t {
    if ( sym->N.Name.Short == 0 ) {
        const uint8_t* strtab = bof
            + hdr->PointerToSymbolTable
            + static_cast<uint32_t>( hdr->NumberOfSymbols ) * COFF_SYMBOL_SIZE;
        const char* name = reinterpret_cast<const char*>( strtab + sym->N.Name.Long );

        uint32_t n = 0;
        while ( n < out_max - 1 && name[ n ] ) {
            out[ n ] = name[ n ];
            n++;
        }
        out[ n ] = 0;
        return n;
    }
    else {
        uint32_t n = 0;
        while ( n < 8 && n < out_max - 1 && sym->N.ShortName[ n ] ) {
            out[ n ] = sym->N.ShortName[ n ];
            n++;
        }
        out[ n ] = 0;
        return n;
    }
}

} // namespace

auto declfn instance::bof_resolve_external(
    _In_ const char* name
) -> uintptr_t {
    //
    // detect __imp_ prefix
    //
    bool        is_imp = false;
    const char* lookup = name;

    if ( name[ 0 ] == '_' && name[ 1 ] == '_' && name[ 2 ] == 'i'
      && name[ 3 ] == 'm' && name[ 4 ] == 'p' && name[ 5 ] == '_' ) {
        lookup = name + 6;
        is_imp = true;
    }

    uintptr_t resolved = 0;

    //
    // 1. Beacon API table
    //
    const uint32_t h = hash_string( lookup );

    if ( h == expr::hash_string( "BeaconDataParse" ) )   resolved = reinterpret_cast<uintptr_t>( symbol( &BeaconDataParse ) );
    else if ( h == expr::hash_string( "BeaconDataInt" ) )     resolved = reinterpret_cast<uintptr_t>( symbol( &BeaconDataInt ) );
    else if ( h == expr::hash_string( "BeaconDataShort" ) )   resolved = reinterpret_cast<uintptr_t>( symbol( &BeaconDataShort ) );
    else if ( h == expr::hash_string( "BeaconDataLength" ) )  resolved = reinterpret_cast<uintptr_t>( symbol( &BeaconDataLength ) );
    else if ( h == expr::hash_string( "BeaconDataExtract" ) ) resolved = reinterpret_cast<uintptr_t>( symbol( &BeaconDataExtract ) );
    else if ( h == expr::hash_string( "BeaconDataPtr" ) )     resolved = reinterpret_cast<uintptr_t>( symbol( &BeaconDataPtr ) );
    else if ( h == expr::hash_string( "BeaconOutput" ) )      resolved = reinterpret_cast<uintptr_t>( symbol( &BeaconOutput ) );
    else if ( h == expr::hash_string( "BeaconPrintf" ) )      resolved = reinterpret_cast<uintptr_t>( symbol( &BeaconPrintf ) );

    //
    // 2. LIB$FUNC convention
    //
    if ( !resolved ) {
        const char* dollar = nullptr;
        for ( const char* p = lookup; *p; p++ ) {
            if ( *p == '$' ) { dollar = p; break; }
        }

        if ( dollar ) {
            char lib[ 256 ];
            char func[ 256 ];

            const uint32_t lib_len  = static_cast<uint32_t>( dollar - lookup );
            const uint32_t func_len = cstr_len( dollar + 1 );

            if ( lib_len < sizeof( lib ) && func_len < sizeof( func ) ) {
                for ( uint32_t i = 0; i < lib_len; i++ ) { lib[ i ] = lookup[ i ]; }
                lib[ lib_len ] = 0;
                for ( uint32_t i = 0; i < func_len; i++ ) { func[ i ] = dollar[ 1 + i ]; }
                func[ func_len ] = 0;

                HMODULE mod = kernel32.LoadLibraryA( lib );
                if ( mod ) {
                    resolved = reinterpret_cast<uintptr_t>( kernel32.GetProcAddress( mod, func ) );
                }
            }
        }
    }

    //
    // 3. Fallback: try common modules
    //
    if ( !resolved ) {
                const char* fallback[] = {
            symbol<const char*>( "kernel32.dll" ),
            symbol<const char*>( "user32.dll" ),
            symbol<const char*>( "advapi32.dll" ),
            symbol<const char*>( "ntdll.dll" )
        };

        for ( const char* mod_name : fallback ) {
            HMODULE mod = kernel32.GetModuleHandleA( mod_name );
            if ( mod ) {
                FARPROC p = kernel32.GetProcAddress( mod, lookup );
                if ( p ) {
                    resolved = reinterpret_cast<uintptr_t>( p );
                    break;
                }
            }
        }
    }

    if ( !resolved ) {
        return 0;
    }

    //
    // if __imp_, allocate a slot and store the function pointer there.
    // the BOF's `call [__imp_xxx]` will read through this slot.
    //
    if ( is_imp ) {
        BeaconCtx* ctx = beacon_ctx();
        if ( ctx->bof_imp_next >= BEACON_IMP_SLOTS ) {
            return 0;
        }

        uintptr_t* slot = &ctx->bof_imp_slots[ ctx->bof_imp_next ];
        *slot           = resolved;
        ctx->bof_imp_next++;
        return reinterpret_cast<uintptr_t>( slot );
    }

    return resolved;
}

auto declfn instance::bof_execute(
    _In_ ImplantArgs* args
) -> bool {
    //
    // initialize output context
    //
    BeaconCtx* ctx  = beacon_ctx();
    ctx->output     = args->output;
    ctx->output_max = args->output_max;
    ctx->output_len = 0;
    ctx->bof_imp_next   = 0;

    const uint8_t*            bof  = static_cast<const uint8_t*>( args->bof_data );
    const IMAGE_FILE_HEADER*  hdr  = reinterpret_cast<const IMAGE_FILE_HEADER*>( bof );

    //
    // 1. Validate COFF
    //
    if ( hdr->Machine != IMAGE_FILE_MACHINE_AMD64 ) {
        beacon_append( "[-] bof: not amd64\n", 19 );
        args->output_len = ctx->output_len;
        args->exit_code  = 1;
        return false;
    }

    if ( hdr->NumberOfSections == 0 || hdr->NumberOfSymbols == 0 ) {
        beacon_append( "[-] bof: no sections/symbols\n", 28 );
        args->output_len = ctx->output_len;
        args->exit_code  = 1;
        return false;
    }

        //
    // COFF .obj sections all have VirtualAddress == 0.
    // Assign sequential aligned RVAs so sections do not overlap in the image.
    //
    IMAGE_SECTION_HEADER* sections =
        reinterpret_cast<IMAGE_SECTION_HEADER*>(
            const_cast<uint8_t*>( bof ) + sizeof( IMAGE_FILE_HEADER ) );

    uint32_t layout = 0;
    for ( uint32_t i = 0; i < hdr->NumberOfSections; i++ ) {
        const uint32_t vs = sections[ i ].Misc.VirtualSize;
        const uint32_t rs = sections[ i ].SizeOfRawData;
        const uint32_t sz = ( rs > vs ) ? rs : vs;

        sections[ i ].VirtualAddress = layout;
        layout += ( sz + 0xFu ) & ~0xFu;
    }

    //
    // 2. Compute image size and allocate
    //
    const uint32_t image_size = ( layout + 0xFFFu ) & ~0xFFFu;
    const uint32_t slots_size = BEACON_IMP_SLOTS * sizeof( uintptr_t );
    const uint32_t alloc_size = ( image_size + slots_size + 0xFFFu ) & ~0xFFFu;

    uint8_t* image = static_cast<uint8_t*>(
        kernel32.VirtualAlloc( nullptr, alloc_size,
                               MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE )
    );
    if ( !image ) {
        beacon_append( "[-] bof: VirtualAlloc failed\n", 30 );
        args->output_len = ctx->output_len;
        args->exit_code  = 1;
        return false;
    }

    ctx->bof_imp_slots = reinterpret_cast<uintptr_t*>( image + image_size );
    ctx->bof_imp_next  = 0;
    //
    // 3. Copy sections (with bounds check)
    //
    for ( uint32_t i = 0; i < hdr->NumberOfSections; i++ ) {
        const IMAGE_SECTION_HEADER& s = sections[ i ];
        uint8_t* dst = image + s.VirtualAddress;

        if ( s.SizeOfRawData > 0 ) {
            if ( s.PointerToRawData + s.SizeOfRawData > args->bof_size ) {
                beacon_append( "[-] bof: section OOB\n", 22 );
                kernel32.VirtualFree( image, 0, MEM_RELEASE );
                args->output_len = ctx->output_len;
                args->exit_code  = 1;
                return false;
            }
            memory::copy( dst, const_cast<uint8_t*>( bof + s.PointerToRawData ), s.SizeOfRawData );
        }
    }

    //
    // 4. Locate `go`
    //
    const uint8_t* symtab = bof + hdr->PointerToSymbolTable;
    uintptr_t      go_addr = 0;
    char           sym_name[ 256 ];

    for ( uint32_t i = 0; i < hdr->NumberOfSymbols; ) {
        const IMAGE_SYMBOL* sym = reinterpret_cast<const IMAGE_SYMBOL*>(
            symtab + static_cast<uint32_t>( i ) * COFF_SYMBOL_SIZE
        );

        symbol_name( bof, hdr, sym, sym_name, sizeof( sym_name ) );

        if ( sym->SectionNumber > 0 && cstr_eq( sym_name, "go" ) ) {
            go_addr = reinterpret_cast<uintptr_t>(
                image
                + sections[ sym->SectionNumber - 1 ].VirtualAddress
                + sym->Value
            );
            break;
        }

        i += 1 + sym->NumberOfAuxSymbols;
    }

    if ( !go_addr ) {
        beacon_append( "[-] bof: `go` not found\n", 25 );
        kernel32.VirtualFree( image, 0, MEM_RELEASE );
        args->output_len = beacon_ctx()->output_len;
        args->exit_code  = 1;
        return false;
    }

    //
    // 5. Process relocations
    //
    for ( uint32_t i = 0; i < hdr->NumberOfSections; i++ ) {
        const IMAGE_SECTION_HEADER& s = sections[ i ];
        if ( s.NumberOfRelocations == 0 ) {
            continue;
        }

        const uint8_t* reltab = bof + s.PointerToRelocations;

        for ( uint32_t r = 0; r < s.NumberOfRelocations; r++ ) {
            const IMAGE_RELOCATION* rel = reinterpret_cast<const IMAGE_RELOCATION*>(
                reltab + r * COFF_RELOC_SIZE
            );

            const IMAGE_SYMBOL* sym = reinterpret_cast<const IMAGE_SYMBOL*>(
                symtab + static_cast<uint32_t>( rel->SymbolTableIndex ) * COFF_SYMBOL_SIZE
            );

            uintptr_t target = 0;

            if ( sym->SectionNumber > 0 ) {
                target = reinterpret_cast<uintptr_t>(
                    image
                    + sections[ sym->SectionNumber - 1 ].VirtualAddress
                    + sym->Value
                );
            }
            else {
                symbol_name( bof, hdr, sym, sym_name, sizeof( sym_name ) );
                target = bof_resolve_external( sym_name );

                if ( !target ) {
                    beacon_append( "[-] bof: unresolved symbol: ", 29 );
                    beacon_append( sym_name, cstr_len( sym_name ) );
                    beacon_append( "\n", 1 );
                    kernel32.VirtualFree( image, 0, MEM_RELEASE );
                    args->output_len = beacon_ctx()->output_len;
                    args->exit_code  = 1;
                    return false;
                }
            }

            uint8_t* patch = image + s.VirtualAddress + rel->VirtualAddress;

            // Helper: apply a REL32-style relocation while preserving the addend.
            auto apply_rel32 = []( uint8_t* p, uintptr_t target, int extra ) {
                int32_t  addend = *reinterpret_cast<int32_t*>( p );
                int64_t  base   = static_cast<int64_t>( reinterpret_cast<uintptr_t>( p ) ) + 4 + extra;
                int64_t  disp   = static_cast<int64_t>( target ) + addend - base;
                *reinterpret_cast<int32_t*>( p ) = static_cast<int32_t>( disp );
            };

            switch ( rel->Type ) {
                case IMAGE_REL_AMD64_ADDR64: {
                    uint64_t addend = *reinterpret_cast<uint64_t*>( patch );
                    *reinterpret_cast<uint64_t*>( patch ) =
                        static_cast<uint64_t>( target ) + addend;
                    break;
                }
                case IMAGE_REL_AMD64_ADDR32NB: {
                    uint32_t addend = *reinterpret_cast<uint32_t*>( patch );
                    *reinterpret_cast<uint32_t*>( patch ) =
                        static_cast<uint32_t>( target - reinterpret_cast<uintptr_t>( image ) ) + addend;
                    break;
                }
                case IMAGE_REL_AMD64_REL32:   apply_rel32( patch, target, 0 ); break;
                case IMAGE_REL_AMD64_REL32_1: apply_rel32( patch, target, 1 ); break;
                case IMAGE_REL_AMD64_REL32_2: apply_rel32( patch, target, 2 ); break;
                case IMAGE_REL_AMD64_REL32_3: apply_rel32( patch, target, 3 ); break;
                case IMAGE_REL_AMD64_REL32_4: apply_rel32( patch, target, 4 ); break;
                case IMAGE_REL_AMD64_REL32_5: apply_rel32( patch, target, 5 ); break;
                default: {
                    beacon_append( "[-] bof: unsupported relocation\n", 32 );
                    kernel32.VirtualFree( image, 0, MEM_RELEASE );
                    args->output_len = beacon_ctx()->output_len;
                    args->exit_code  = 1;
                    return false;
                }
            }
        }
    }

    //
    // 6. Invoke go(args, len)
    //
    typedef void ( *GoFn )( char*, int );
    GoFn go = reinterpret_cast<GoFn>( go_addr );
    go( const_cast<char*>( static_cast<const char*>( args->bof_args_data ) ),
        static_cast<int>( args->bof_args_size ) );

    //
    // 7. Cleanup
    //
    kernel32.VirtualFree( image, 0, MEM_RELEASE );

    args->output_len = beacon_ctx()->output_len;
    args->exit_code  = 0;
    return true;
}