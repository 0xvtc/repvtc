#include <common.h>
#include <beacon.h>

using namespace stardust;

//
// NOTE: BeaconCtx is defined in <beacon.h> at global scope.
// Do NOT redefine it here inside stardust::.
//

namespace stardust {

__attribute__((section(".rdata")))
BeaconCtx g_bctx = {};

auto declfn beacon_ctx() -> BeaconCtx* {
    return symbol( &g_bctx );
}

auto declfn beacon_append(
    _In_ const char* data,
    _In_ uint32_t    len
) -> void {
    BeaconCtx* ctx = beacon_ctx();
    if ( !ctx->output || ctx->output_len >= ctx->output_max ) {
        return;
    }

    uint32_t space = ctx->output_max - ctx->output_len;
    if ( len > space ) {
        len = space;
    }

    for ( uint32_t i = 0; i < len; i++ ) {
        ctx->output[ ctx->output_len + i ] = data[ i ];
    }
    ctx->output_len += len;
}

} // namespace stardust

//
// Debug output via OutputDebugStringA
//
#if defined( DEBUG )

namespace {
typedef void ( WINAPI *OutputDebugStringAFn )( const char* );

__attribute__((section(".rdata")))
OutputDebugStringAFn g_odsa = nullptr;

__attribute__((section(".text$B")))
OutputDebugStringAFn* odsa_slot() {
    return symbol<OutputDebugStringAFn*>( &g_odsa );
}
} // namespace

extern "C" {

auto declfn dbg_init( void* fn ) -> void {
    *odsa_slot() = reinterpret_cast<OutputDebugStringAFn>( fn );
}

auto declfn dbg_printf( const char* fmt, ... ) -> void {
    OutputDebugStringAFn odsa = *odsa_slot();
    if ( !odsa || !fmt ) {
        return;
    }

    char buf[ 512 ];
    uint32_t pos = 0;

    __builtin_va_list ap;
    __builtin_va_start( ap, fmt );

    for ( const char* p = fmt; *p && pos < sizeof( buf ) - 1; p++ ) {
        if ( *p != '%' ) {
            buf[ pos++ ] = *p;
            continue;
        }
        p++;
        if ( !*p ) {
            break;
        }

        if ( *p == 's' ) {
            const char* s = __builtin_va_arg( ap, const char* );
            if ( !s ) {
                s = "(null)";
            }
            while ( *s && pos < sizeof( buf ) - 1 ) {
                buf[ pos++ ] = *s++;
            }
        }
        else if ( *p == 'd' || *p == 'u' ) {
            unsigned uv = __builtin_va_arg( ap, unsigned );
            if ( *p == 'd' ) {
                int v = static_cast<int>( uv );
                if ( v < 0 ) {
                    buf[ pos++ ] = '-';
                    uv = static_cast<unsigned>( -( v + 1 ) ) + 1;
                }
            }
            char tmp[ 16 ];
            uint32_t n = 0;
            if ( uv == 0 ) {
                tmp[ n++ ] = '0';
            }
            else {
                while ( uv > 0 ) {
                    tmp[ n++ ] = static_cast<char>( '0' + ( uv % 10 ) );
                    uv /= 10;
                }
            }
            while ( n > 0 && pos < sizeof( buf ) - 1 ) {
                buf[ pos++ ] = tmp[ --n ];
            }
        }
        else if ( *p == 'x' ) {
            unsigned v = __builtin_va_arg( ap, unsigned );
            char tmp[ 16 ];
            uint32_t n = 0;
            if ( v == 0 ) {
                tmp[ n++ ] = '0';
            }
            else {
                while ( v > 0 ) {
                    unsigned d = v & 0xF;
                    tmp[ n++ ] = static_cast<char>( d < 10 ? '0' + d : 'a' + d - 10 );
                    v >>= 4;
                }
            }
            while ( n > 0 && pos < sizeof( buf ) - 1 ) {
                buf[ pos++ ] = tmp[ --n ];
            }
        }
        else if ( *p == 'p' ) {
            void* v = __builtin_va_arg( ap, void* );
            uintptr_t uv = reinterpret_cast<uintptr_t>( v );

            buf[ pos++ ] = '0';
            buf[ pos++ ] = 'x';

            char tmp[ 20 ];
            uint32_t n = 0;
            if ( uv == 0 ) {
                tmp[ n++ ] = '0';
            }
            else {
                while ( uv > 0 ) {
                    unsigned d = static_cast<unsigned>( uv & 0xF );
                    tmp[ n++ ] = static_cast<char>( d < 10 ? '0' + d : 'a' + d - 10 );
                    uv >>= 4;
                }
            }
            while ( n > 0 && pos < sizeof( buf ) - 1 ) {
                buf[ pos++ ] = tmp[ --n ];
            }
        }
        else {
            buf[ pos++ ] = '%';
            if ( pos < sizeof( buf ) - 1 ) {
                buf[ pos++ ] = *p;
            }
        }
    }

    __builtin_va_end( ap );
    buf[ pos ] = 0;
    odsa( buf );
}

} // extern "C"

#endif // DEBUG

//
// Beacon API implementations
//

extern "C" {

auto declfn BeaconDataParse(
    datap* parser,
    char*  buffer,
    int    size
) -> void {
    parser->original = buffer;
    parser->buffer   = buffer;
    parser->length   = size;
    parser->size     = size;
}

auto declfn BeaconDataInt(
    datap* parser
) -> int {
    int v = 0;
    if ( parser->length >= 4 ) {
        memory::copy( &v, parser->buffer, 4 );
        parser->buffer += 4;
        parser->length -= 4;
    }
    return v;
}

auto declfn BeaconDataShort(
    datap* parser
) -> short {
    short v = 0;
    if ( parser->length >= 2 ) {
        memory::copy( &v, parser->buffer, 2 );
        parser->buffer += 2;
        parser->length -= 2;
    }
    return v;
}

auto declfn BeaconDataLength(
    datap* parser
) -> int {
    return parser->length;
}

auto declfn BeaconDataExtract(
    datap* parser,
    int*   size
) -> char* {
    int len = BeaconDataInt( parser );
    char* ptr = parser->buffer;
    if ( size ) {
        *size = len;
    }
    parser->buffer += len;
    parser->length -= len;
    return ptr;
}

auto declfn BeaconDataPtr(
    datap* parser,
    int    size
) -> char* {
    char* ptr = parser->buffer;
    parser->buffer += size;
    parser->length -= size;
    return ptr;
}

auto declfn BeaconOutput(
    int   type,
    char* data,
    int   len
) -> void {
    stardust::beacon_append( data, static_cast<uint32_t>( len ) );
}

auto declfn BeaconPrintf(
    int         type,
    const char* fmt,
    ...
) -> void {
    typedef __builtin_va_list va_list;
    va_list ap;
    __builtin_va_start( ap, fmt );

    char buf[ 1024 ];
    uint32_t pos = 0;

    for ( const char* p = fmt; *p && pos < sizeof( buf ) - 1; p++ ) {
        if ( *p != '%' ) {
            buf[ pos++ ] = *p;
            continue;
        }

        p++;
        if ( *p == 's' ) {
            const char* s = __builtin_va_arg( ap, const char* );
            if ( !s ) {
                s = "(null)";
            }
            while ( *s && pos < sizeof( buf ) - 1 ) {
                buf[ pos++ ] = *s++;
            }
        }
        else if ( *p == 'd' || *p == 'u' || *p == 'x' ) {
            int v = __builtin_va_arg( ap, int );
            char tmp[ 32 ];
            uint32_t n = 0;

            if ( *p == 'd' && v < 0 ) {
                buf[ pos++ ] = '-';
                v = -v;
            }

            uint32_t uv = static_cast<uint32_t>( v );
            uint32_t base = ( *p == 'x' ) ? 16 : 10;

            if ( uv == 0 ) {
                tmp[ n++ ] = '0';
            }
            else {
                while ( uv > 0 ) {
                    uint32_t d = uv % base;
                    tmp[ n++ ] = static_cast<char>( d < 10 ? '0' + d : 'a' + d - 10 );
                    uv /= base;
                }
            }

            while ( n > 0 ) {
                buf[ pos++ ] = tmp[ --n ];
            }
        }
        else {
            buf[ pos++ ] = '%';
            if ( *p ) {
                buf[ pos++ ] = *p;
            }
        }
    }

    __builtin_va_end( ap );
    stardust::beacon_append( buf, pos );
}

} // extern "C"

extern "C" {

__attribute__((section(".text$B")))
void* memcpy(void* dst, const void* src, size_t n) {
    uint8_t*       d = static_cast<uint8_t*>( dst );
    const uint8_t* s = static_cast<const uint8_t*>( src );
    for ( size_t i = 0; i < n; i++ ) {
        d[ i ] = s[ i ];
    }
    return dst;
}

__attribute__((section(".text$B")))
void* memset(void* dst, int c, size_t n) {
    uint8_t* d = static_cast<uint8_t*>( dst );
    for ( size_t i = 0; i < n; i++ ) {
        d[ i ] = static_cast<uint8_t>( c );
    }
    return dst;
}

__attribute__((section(".text$B")))
size_t strlen(const char* s) {
    size_t n = 0;
    while ( s[ n ] ) { n++; }
    return n;
}

__attribute__((section(".text$B")))
int strcmp(const char* a, const char* b) {
    while ( *a && *a == *b ) {
        a++; b++;
    }
    return static_cast<int>( static_cast<unsigned char>( *a ) )
         - static_cast<int>( static_cast<unsigned char>( *b ) );
}

} // extern "C"