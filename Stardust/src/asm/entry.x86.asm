[BITS 32]
DEFAULT REL
EXTERN _entry
GLOBAL _stardust
GLOBAL _RipStart

[SECTION .text$A]
_stardust:
    jmp _entry               

_RipStart:
    call _RipPtr
_rip_ret:                   
    ret

_RipPtr:
    mov  eax, [esp]
    sub  eax, _rip_ret - _stardust
    ret