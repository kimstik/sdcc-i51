; unsigned int keil_sub16(unsigned int, unsigned int): R6:R7 -= R4:R5 (high:low).
; Clobbers A and arithmetic flags only, apart from the result registers.
        CLR C
        MOV A,R7
        SUBB A,R5
        MOV R7,A
        MOV A,R6
        SUBB A,R4
        MOV R6,A
        RET
