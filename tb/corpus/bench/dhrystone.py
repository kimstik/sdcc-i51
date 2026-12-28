"""Dhrystone 2.1, SDCC's MCS51 port. Simulator comparison, not a board score."""


URL = 'https://svn.code.sf.net/p/sdcc/code/!svn/bc/17514/trunk/sdcc-extra/historygraphs/dhrystone-mcs51/'
SOURCES = {
    'dhry.h': (URL + 'dhry.h', '8d026fe1e7430662b10875f1bbfdc586cbf0862e339ef226e413310a667fc3da'),
    'dhry_1.c': (URL + 'dhry_1.c', '4b47d1cd71f9fbde495c7f0e16fa55232778dbe819f2cf2cd02abc33d511dc4f'),
    'dhry_2.c': (URL + 'dhry_2.c', '787fb4dee6415d3ffad2a1687f2afbc84781af254493bd0611f7f45d7973fc66'),
}
RUNS = 100  # Arr_2_Glob[8][7] ends at RUNS + 10 in a signed 16-bit int.


DECLS = """void start_time(void);
void stop_time(void);

static unsigned char valid_record(Rec_Pointer p, Enumeration e, int i)
{
    return p->Ptr_Comp == Next_Ptr_Glob && p->Discr == Ident_1 &&
           p->variant.var_1.Enum_Comp == e && p->variant.var_1.Int_Comp == i &&
           !strcmp(p->variant.var_1.Str_Comp, "DHRYSTONE PROGRAM, SOME STRING");
}

"""

CHECK = """  stop_time();
  return Int_Glob == 5 && Bool_Glob == 1 && Ch_1_Glob == 'A' && Ch_2_Glob == 'B' &&
         Arr_1_Glob[8] == 7 && Arr_1_Glob[9] == 7 && Arr_1_Glob[38] == 8 &&
         Arr_2_Glob[8][7] == Number_Of_Runs + 10 && Arr_2_Glob[8][8] == 8 &&
         Arr_2_Glob[8][9] == 8 && Arr_2_Glob[28][8] == 7 &&
         Ptr_Glob == &malloc_2 && Next_Ptr_Glob == &malloc_1 &&
         valid_record(Ptr_Glob, Ident_3, 17) && valid_record(Next_Ptr_Glob, Ident_2, 18) &&
         Int_1_Loc == 5 && Int_2_Loc == 13 && Int_3_Loc == 7 && Enum_Loc == Ident_2 &&
         !strcmp(Str_1_Loc, "DHRYSTONE PROGRAM, 1'ST STRING") &&
         !strcmp(Str_2_Loc, "DHRYSTONE PROGRAM, 2'ND STRING");
}

"""


def prepare(cache):
    files = {name: (cache / name).read_text(encoding='ascii') for name in SOURCES}
    # Replace only the board I/O, timing and final report. Keep the loop and both translation units.
    code = files['dhry_1.c'].replace('void main (void)', 'unsigned char bench(void)').replace('  init();', '')
    files['dhry_1.c'] = (code[:code.index('//extern void')] + DECLS +
                         code[code.index('Rec_Type malloc_1;'):code.index('  printf (')] +
                         f'  Number_Of_Runs = {RUNS};\n  start_time();\n' +
                         code[code.index('  for (Run_Index ='):code.index('  /* Stop timer */')] +
                         CHECK + code[code.index('void Proc_1 ('):])
    # The shared mcs51-large runtime uses the default calling convention, not --stack-auto.
    return 'large', files, ['-DNOSTRUCTASSIGN'], RUNS
