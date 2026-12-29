#include "textflag.h"

// func asmOutb(port uint16, val byte)
TEXT ·asmOutb(SB), NOSPLIT, $0-3
	MOVBLZX val+2(FP), AX
	MOVWLZX port+0(FP), DX
	BYTE $0xee // OUTB AL, DX
	RET
