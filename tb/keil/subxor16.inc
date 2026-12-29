; keil_subxor16: R6:R7 = (R6:R7 - R4:R5) XOR R2:R3 (high:low).
; XRL preserves the borrow from the low byte.
        CLR C
        MOV A,R7
        SUBB A,R5
        XRL A,R3
        MOV R7,A
        MOV A,R6
        SUBB A,R4
        XRL A,R2
        MOV R6,A
        RET
