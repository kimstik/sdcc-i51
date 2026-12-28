; unsigned int keil_inc16(unsigned int): R6 high, R7 low, in and out.
; Clobbers A and arithmetic flags only, apart from the result registers.
        MOV A,R7
        ADD A,#1
        MOV R7,A
        CLR A
        ADDC A,R6
        MOV R6,A
        RET
