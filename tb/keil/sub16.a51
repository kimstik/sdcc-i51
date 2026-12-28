; Assemble from this directory; invoke from C51 with REGPARMS and bank 0.
        NAME KEIL_SUB16
?PR?_keil_sub16?KEIL_SUB16 SEGMENT CODE
        PUBLIC _keil_sub16
        RSEG ?PR?_keil_sub16?KEIL_SUB16
        USING 0
_keil_sub16:
$INCLUDE (sub16.inc)
        END
