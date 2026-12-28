"""Run one workload per Embench-IoT program, not a normalized Embench score."""

import re
import struct
import tarfile


REV = '09c2ed8c3b7008c95d08b038de4a3f6dc103ed70'
SOURCES = {'embench.tar.gz': ('https://codeload.github.com/embench/embench-iot/tar.gz/' + REV,
                              '715bd9f368564cebb2694c555d35d58028fe0293ac7635a2528863fde57f0480')}
NAMES = ('aha-mont64', 'crc32', 'depthconv', 'edn', 'huffbench', 'matmult-int', 'md5sum', 'nettle-aes',
         'nettle-sha256', 'nsichneu', 'picojpeg', 'qrduino', 'sglib-combined', 'slre', 'statemate',
         'tarfind', 'ud', 'wikisort', 'xgboost')

# Keep each upstream benchmark() and verify_benchmark(). No cache warmup on the 8052.
DRIVER = '''
#include "support.h"
void start_time(void);
void stop_time(void);
unsigned char bench(void)
{
    initialise_benchmark();
    start_time();
    volatile int result = benchmark();
    stop_time();
    return verify_benchmark(result) == 1;
}
'''


def check_sorts(sim, out, run):
    # Upstream compares only the final array. Observe every input and output on
    # a separate run of the timed binary, including the original indices of ties.
    listing = (out / 'libwikisort.rst').read_text()
    array, = re.findall(r'^ +([0-9A-F]+) +\d+ _array1::', listing, re.M)
    call, = re.findall(r'^ +([0-9A-F]+) 12 [^\n]+lcall\s+_WikiSort\b', listing, re.M)
    addr, pc = int(array, 16), int(call, 16)
    commands = f'break 0x{pc:x}\nbreak 0x{pc+3:x}\n' + f'run\ndump xram 0x{addr:x} 0x{addr+2399:x} 12\n' * 18 + 'quit\n'
    trace = run([sim, '-t', '8052', '-X', '12M', 'check.ihx'], out, commands)
    stops = re.findall(r'^Stop at 0x([0-9a-fA-F]+): .*Breakpoint', trace, re.M)
    rows = re.findall(r'^0x[0-9a-f]+ +((?:[0-9a-f]{2} ){12})', trace, re.M)
    if [int(x, 16) for x in stops] != [pc, pc + 3] * 9 or len(rows) != 3600:
        raise ValueError('incomplete WikiSort trace')
    data = list(struct.iter_unpack('<iH', bytes.fromhex(''.join(rows))))
    for i in range(0, len(data), 800):
        source, result = data[i:i+400], data[i+400:i+800]
        if any(index != j for j, (_, index) in enumerate(source)) or sorted(source) != result:
            raise ValueError(f'WikiSort case {i // 800}: incorrect or unstable sort')


def prepare(cache, name):
    with tarfile.open(cache / 'embench.tar.gz') as archive:
        root = 'embench-iot-' + REV + '/'
        src = root + 'src/'
        if {p[len(src):].partition('/')[0] for p in archive.getnames() if p.startswith(src)} != set(NAMES):
            raise ValueError('Embench inventory changed')
        paths = [root + 'support/' + f for f in ('beebsc.c', 'beebsc.h', 'support.h')]
        paths += [p for p in archive.getnames() if p.startswith(src + name + '/') and p.endswith(('.c', '.h'))]
        files = {p.split('/')[-1]: archive.extractfile(p).read().decode() for p in paths}
    files['driver.c'] = DRIVER
    for key, text in files.items():
        if key.endswith('.c'):
            text = re.sub(r'(#define\s+LOCAL_SCALE_FACTOR\s+)\d+', r'\g<1>1', text)
            files[key] = '#define __attribute__(x)\n#define __attribute(x)\n' + text
    if name == 'picojpeg':
        # Keep the IDCT rounding and shift unsigned 32-bit before narrowing to int16.
        files['libpicojpeg.c'] = files['libpicojpeg.c'].replace('1U << (PJPG_DCT_SCALE_BITS - 1)', '1UL << (PJPG_DCT_SCALE_BITS - 1)')
    if name == 'matmult-int':
        # Promote the product, not the ABI. The remainder fits in a 16-bit int.
        if files['matmult-int.c'].count('Seed * 133') != 1:
            raise ValueError('unexpected LCG')
        files['matmult-int.c'] = files['matmult-int.c'].replace('Seed * 133', 'Seed * 133L')
    if name in ('huffbench', 'sglib-combined', 'qrduino', 'md5sum'):
        # beebsc requires an exact multiple of sizeof(void *), three on MCS51.
        for key, text in files.items():
            files[key] = re.sub(r'#define HEAP_SIZE (.+)', r'#define HEAP_SIZE (((\1) + 2) / 3 * 3)', text)
    # Function pointers with arguments and recursion require the stack ABI.
    # Large, non-recursive scratch buffers cannot live on the 256-byte stack.
    if name == 'xgboost':
        # At scale 1 the upstream threshold rounds to zero. Independent traversal
        # of the 400 trees gives 126 correct classifications on the 128 samples.
        files['driver.c'] = files['driver.c'].replace('return verify_benchmark', 'return result == 126 && verify_benchmark')
    if name == 'aha-mont64':
        code = files['mont64.c']
        for decl in ('uint64 a, b, m, hr,', 'uint64 phi, plo;', 'volatile uint64 rinv, mprime;',
                     'uint64 thi, tlo, tm,', 'uint64 u0, u1, v0,', 'uint64 w0, w1, w2;'):
            code = code.replace(decl, 'static ' + decl)
        # All four output arguments point to the static workspace above.
        code = code.replace('uint64 * ', 'uint64 __xdata * ')
        # Keep benchmark_body's spills off the stack: with --stack-auto the
        # nested montmul -> mulul64 -> __mullonglong call reaches SP = 0xff.
        files['mont64.c'] = re.sub(r'^(?:mulul64|modul64|montmul|xbinGCD) \(uint64 [^\n]*\)$', r'\g<0> __reentrant', code, flags=re.M)
    if name == 'depthconv':
        code = files['depthconv.c']
        # Save the precomputed dimensions in XRAM, recomputing them on every invocation.
        # The eleven arguments all point at file-scope, writable objects in large model.
        code = re.sub(r'\b(RuntimeShape|DepthwiseParams|int32_t|int8_t) \*(?=\w)', r'\1 __xdata *', code)
        # Inline shape accessors reuse the live batch slot for a shape pointer on MCS51.
        code = code.replace('static inline ', 'static ')
        begin, end = code.index('const int stride_width ='), code.index('for (int batch =')
        init = re.sub(r'const (int(?:32_t)?) (\w+) =', r'static \1 \2; \2 =', code[begin:end])
        files['depthconv.c'] = code[:begin] + init + code[end:]
    if name == 'nsichneu':
        # One function with 126 unrolled transitions exceeds the compiler's time
        # budget. Each transition uses only its own locals and the volatile globals.
        code = files['libnsichneu.c']
        start, end = code.index('/* Permutation'), code.index('      }\n\n  return 0;')
        steps = re.split(r'(?=/\* Permutation)', code[start:end])[1:]
        if len(steps) != 126 or any(step.count('{') != 2 or step.count('}') != 2 for step in steps):
            raise ValueError('unexpected transition boundaries')
        parts = [f'static void transitions{i}(void)\n{{\n' + ''.join(steps[i:i+14]) + '}\n' for i in range(0, 126, 14)]
        calls = ''.join(f'transitions{i}();\n' for i in range(0, 126, 14))
        pos = code.index('static int  benchmark_body')
        files['libnsichneu.c'] = code[:pos] + ''.join(parts) + code[pos:start] + calls + code[end:]
    if name == 'slre':
        code = files['libslre.c'].replace('struct regex_info *info', 'struct regex_info __xdata *info')
        code = re.sub(r'\b((?:bar|doh|setup_branch_points|match_set) \((?:const char |struct )[^)]*\))', r'\1 __reentrant', code)
        code = re.sub(r'const char \*s\b', 'const char __xdata *s', code).replace('const char *', 'const char __code *')
        code = code.replace('char *regexes[]', 'const char __code *regexes[]').replace('struct bracket_pair *b', 'struct bracket_pair __xdata *b')
        code = code.replace('(unsigned char *)', '(const unsigned char *)')
        files['slre.h'] = files['slre.h'].replace('const char *regexp', 'const char __code *regexp').replace('const char *buf', 'const char __xdata *buf')
        # At most 45 text characters, 15 pattern characters and error codes -9..-1.
        i, j = code.index('int i, j, n, step;'), code.index('static int\ndoh')
        code = code[:i] + code[i:j].replace('int ', 'signed char ') + code[j:]
        files['libslre.c'] = '#pragma noinvariant\n#pragma nogcse\n' + code
    if name == 'nettle-aes':
        files['nettle-aes.c'] = re.sub(r'(?m)^(\s*)struct aes_ctx (encctx|decctx);', r'\1static struct aes_ctx \2;', files['nettle-aes.c'])
    if name == 'nettle-sha256':
        code = files['nettle-sha256.c']
        for decl in ('struct sha256_ctx ctx;', 'uint32_t data[SHA256_DATA_LENGTH];', 'uint32_t A, B, C, D, E, F, G, H;'):
            code = code.replace(decl, 'static ' + decl)
        # The reference loop counts 32-bit words but indexes bytes. Check all 32 bytes.
        code = code.replace('i < _SHA256_DIGEST_LENGTH;', 'i < sizeof (hash);')
        # SDCC has no abort(). Make this error path fail the run instead.
        files['nettle-sha256.c'] = 'volatile unsigned char aborted;\n' + code.replace('abort ();', 'aborted = 1; return;')
        files['driver.c'] = 'extern volatile unsigned char aborted;\n' + files['driver.c'].replace('return verify_benchmark', 'return !aborted && verify_benchmark')
    if name == 'sglib-combined':
        # A 100-node red-black tree has height <= 2 log2(101). Only the generated
        # routines need a stack ABI. Keep the benchmark's scratch arrays in XRAM.
        code = '#define SGLIB_MAX_TREE_DEEP 16\n' + files['combined.c']
        i, j = code.index('SGLIB_DEFINE_DL_LIST_PROTOTYPES'), code.index('int\nverify_benchmark')
        files['combined.c'] = code[:i] + '#pragma save\n#pragma stackauto\n' + code[i:j] + '#pragma restore\n' + code[j:]
    if name == 'wikisort':
        code = files['libwikisort.c'].replace('Test cache[CACHE_SIZE];', 'static Test cache[CACHE_SIZE];')
        code = code.replace('Test exp[] =', 'static const Test exp[] =').replace('sqrt (decimal_step)', 'sqrtf (decimal_step)')
        code = code.replace('int value;', 'long value;').replace('RAND_MAX / 5', 'RAND_MAX / 5L')
        code = re.sub(r'Test (array|cache)\[\]', r'Test *\1', code).replace('Test *', 'Test __xdata *')
        # Pass just the two keys to the callback. A structure in XRAM cannot be
        # passed as a near pointer, and the comparator never reads the index.
        code = code.replace('Test item1, Test item2', 'long item1, long item2').replace('item1.value < item2.value', 'item1 < item2')
        code = code.replace('(*Comparison) (Test, Test);', '(*Comparison) (long, long);\n#define compare(x,y) compare((x).value, (y).value)')
        # All nine sorts have 400 elements. Even a whole input fits the 512-entry
        # cache. Do not allocate the unreachable internal-buffer path's stack frame.
        if 'const long max_size = 400;' not in code or '#define CACHE_SIZE 512' not in code:
            raise ValueError('WikiSort cache bound changed')
        i, j = code.index('Range bufferA,'), code.index('Range A = MakeRange (start, mid)')
        code = code[:i] + code[j:]
        i, j = code.index('if (Range_length (level1)'), code.index('decimal_step += decimal_step;')
        code = code[:i] + '}\n}\n' + code[j:]
        # The non-recursive sort and its range temporaries need XRAM. Its helpers
        # would consume 96 bytes of direct RAM for spills alone, so use the stack.
        # Use function attributes, not #pragma stackauto: memcpy has the normal ABI.
        # Keep Range arguments on the stack throughout. Passing one back into
        # static storage can lose its IDATA tag on the second Range_length call.
        functions = r'Range_length|BinaryFirst|BinaryLast|InsertionSort|Reverse|BlockSwap|Rotate|WikiMerge|TestCompare|Testing\w+'
        signatures = rf'(?m)^((?:{functions}|typedef .*\(\*\s*(?:Comparison|TestCasePtr)\))[^;{{]*\))(?=;|\s*\{{)'
        files['libwikisort.c'] = re.sub(signatures, r'\1 __reentrant', code)
    if name == 'edn':
        # The reference uses signed 32-bit products and a 32-bit codebook result.
        code = files['libedn.c'].replace('static int e;', 'static long int e;')
        code = re.sub(r'(?m)^(\s*)((?:short unsigned int in_[ab]|long int exp_output)\[200\] =)', r'\1static const \2', code)
        for lhs in ('scaler', 'b[i]', 'array1[i + j]', 'x0', 'x1', 'b[n - 1]'):
            code = code.replace(lhs + ' * ', '(long)' + lhs + ' * ')
        code = re.sub(r'\* r\[(\d+)\]', r'* (long)r[\1]', code)
        code = code.replace('= d[k * j]', '= (long)d[k * j]')
        files['libedn.c'] = code
    if name == 'md5sum':
        # The upstream verification compares all 32 bits, not the low 16.
        for key in ('support.h', 'md5.c', 'driver.c'):
            text = re.sub(r'\bint(\s+(?:benchmark_body|benchmark|verify_benchmark)\s*\()', r'long\1', files[key])
            text = text.replace('int __attribute__ ((noinline))', 'long __attribute__ ((noinline))')
            text = text.replace('verify_benchmark (int ', 'verify_benchmark (long ').replace('volatile int result', 'volatile long result')
            files[key] = text
        # Check all four little-endian words, not just their XOR. The input is
        # bytes(i % 256 for i in range(1000)), digest cbecbdb0fdd5cec1e242493b6008cc79.
        files['md5.c'] = files['md5.c'].replace('return r == RESULT;', 'return r == RESULT && h0 == 0xb0bdeccbUL && h1 == 0xc1ced5fdUL && h2 == 0x3b4942e2UL && h3 == 0x79cc0860UL;')
    flags = ['-DGLOBAL_SCALE_FACTOR=1', '-DNDEBUG']
    if name in ('depthconv', 'edn', 'nettle-aes', 'nettle-sha256', 'picojpeg', 'qrduino'):
        flags.append('--stack-auto')
    return 'large', files, flags, 1
