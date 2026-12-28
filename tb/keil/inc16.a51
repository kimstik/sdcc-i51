; Assemble from this directory; invoke from C51 with REGPARMS and bank 0.
        NAME KEIL_INC16
?PR?_keil_inc16?KEIL_INC16 SEGMENT CODE
        PUBLIC _keil_inc16
        RSEG ?PR?_keil_inc16?KEIL_INC16
        USING 0
_keil_inc16:
$INCLUDE (inc16.inc)
        END
