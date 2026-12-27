#include <common.h>
#include <constexpr.h>
#include <resolve.h>

using namespace stardust;

__attribute__((section(".rdata")))
static ImplantArgs* g_dbg_args = nullptr;

__attribute__((section(".text$B")))
static ImplantArgs** dbg_args_slot() {
    return symbol<ImplantArgs**>( &g_dbg_args );
}

// __attribute__((section(".text$B")))
// static void dbg_mark( char a, char b, char c, char d ) {
//     ImplantArgs* args = *dbg_args_slot();
//     if ( !args || !args->output ) return;
//     uint32_t off = args->output_len;
//     if ( off + 4 > args->output_max ) return;
//     args->output[ off + 0 ] = a;
//     args->output[ off + 1 ] = b;
//     args->output[ off + 2 ] = c;
//     args->output[ off + 3 ] = d;
//     args->output_len = off + 4;
// }

extern "C" auto declfn entry(
    _In_ void* args
) -> void {
    *dbg_args_slot() = static_cast<ImplantArgs*>( args );
    stardust::instance inst;
    inst.start( args );
}

declfn instance::instance(
    void
) {
    base.address = RipStart();
    base.length  = ( RipData() - base.address ) + END_OFFSET;
    ntdll.handle = resolve::module( expr::hash_string<wchar_t>( L"ntdll.dll" ) );
    kernel32.handle = resolve::module( expr::hash_string<wchar_t>( L"kernel32.dll" ) );

    if ( !ntdll.handle || !kernel32.handle ) {
        return;
    }
    RESOLVE_IMPORT( ntdll );
    RESOLVE_IMPORT( kernel32 );

#ifdef DEBUG
    dbg_init( reinterpret_cast<void*>( kernel32.OutputDebugStringA ) );

    DBG_PRINTF( "instance: ntdll=%p k32=%p VA=%p VF=%p ODSA=%p\n",
                ntdll.handle, kernel32.handle,
                kernel32.VirtualAlloc, kernel32.VirtualFree,
                kernel32.OutputDebugStringA );
#endif
}

auto declfn instance::start(
    _In_ void* arg
) -> void {
    auto args = static_cast<ImplantArgs*>( arg );

    bool ctor_ok = ( kernel32.VirtualAlloc != nullptr )
                && ( kernel32.VirtualFree  != nullptr );

    if ( !ctor_ok ) {
        const char* msg = STR( "[-] start: constructor failed\n" );
        uint32_t len = 0;
        while ( msg[ len ] ) { len++; }
        if ( args && args->output && args->output_max > 0 ) {
            uint32_t off = args->output_len;
            if ( len > args->output_max - off ) {
                len = args->output_max - off;
            }
            for ( uint32_t i = 0; i < len; i++ ) {
                args->output[ off + i ] = msg[ i ];
            }
            args->output_len = off + len;
        }
        if ( args ) {
            args->exit_code = 2;
        }
        return;
    }

    DBG_PRINTF( "start: arg=%p\n", arg );

    if ( !args || !args->bof_data || !args->bof_size
      || !args->output || !args->output_max ) {
        return;
    }

    DBG_PRINTF( "start: bof=%p size=%u\n", args->bof_data, args->bof_size );
    bof_execute( args );
    DBG_PRINTF( "start: done exit=%u outlen=%u\n",
                args->exit_code, args->output_len );
}