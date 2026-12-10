/* Embedded QBE 1.3 entry point for `tess --internal-qbe`
 *
 * Replaces `main.c` when compiling `libtess_qbe.a` so QBE links cleanly into
 * `tess` with zero `main` symbol collision and zero POSIX `getopt.h` dependency.
 * Invoked in a dedicated child `tess --internal-qbe` subprocess so QBE's global
 * state and `die()`/`exit(1)` error paths remain strictly isolated.
 */
#include "all.h"
#include "config.h"
#include <stdint.h>

Target T;

char debug['Z'+1] = {
	['P'] = 0, /* parsing */
	['M'] = 0, /* memory optimization */
	['N'] = 0, /* ssa construction */
	['C'] = 0, /* copy elimination */
	['G'] = 0, /* gvn/gcm */
	['K'] = 0, /* if-conversion */
	['A'] = 0, /* abi lowering */
	['I'] = 0, /* instruction selection */
	['L'] = 0, /* liveness */
	['S'] = 0, /* spilling */
	['R'] = 0, /* reg. allocation */
};

extern Target T_amd64_sysv;
extern Target T_amd64_apple;
extern Target T_amd64_win;
extern Target T_arm64;
extern Target T_arm64_apple;
extern Target T_rv64;

static Target *tlist[] = {
	&T_amd64_sysv,
	&T_amd64_apple,
	&T_amd64_win,
	&T_arm64,
	&T_arm64_apple,
	&T_rv64,
	0
};

static FILE *outf;

static void
data(Dat *d)
{
	emitdat(d, outf);
	if (d->type == DEnd) {
		fputs("/* end data */\n\n", outf);
		freeall();
	}
}

static void
func(Fn *fn)
{
	uint n;

	T.abi0(fn);
	fillcfg(fn);
	filluse(fn);
	promote(fn);
	filluse(fn);
	ssa(fn);
	filluse(fn);
	ssacheck(fn);
	fillalias(fn);
	loadopt(fn);
	filluse(fn);
	fillalias(fn);
	coalesce(fn);
	filluse(fn);
	filldom(fn);
	ssacheck(fn);
	gvn(fn);
	fillcfg(fn);
	simplcfg(fn);
	filluse(fn);
	filldom(fn);
	gcm(fn);
	filluse(fn);
	ssacheck(fn);
	if (T.cansel) {
		ifconvert(fn);
		fillcfg(fn);
		filluse(fn);
		filldom(fn);
		ssacheck(fn);
	}
	T.abi1(fn);
	simpl(fn);
	fillcfg(fn);
	filluse(fn);
	T.isel(fn);
	fillcfg(fn);
	filllive(fn);
	fillloop(fn);
	fillcost(fn);
	spill(fn);
	rega(fn);
	fillcfg(fn);
	simpljmp(fn);
	fillcfg(fn);
	assert(fn->rpo[0] == fn->start);
	for (n = 0;; n++)
		if (n == fn->nblk - 1) {
			fn->rpo[n]->link = 0;
			break;
		} else
			fn->rpo[n]->link = fn->rpo[n + 1];
	T.emitfn(fn, outf);
	fprintf(outf, "/* end function %s */\n\n", fn->name);
	freeall();
}

static void
dbgfile(char *fn)
{
	emitdbgfile(fn, outf);
}

int32_t
tess_qbe_compile_file(const char *target_name, const char *in_path, const char *out_path)
{
	Target **t;
	FILE *inf;
	const char *fname;

	T = Deftgt;
	if (target_name && target_name[0] != '\0') {
		for (t = tlist;; t++) {
			if (!*t) {
				fprintf(stderr, "tess-qbe: unknown target '%s'\n", target_name);
				return 1;
			}
			if (strcmp(target_name, (*t)->name) == 0) {
				T = **t;
				break;
			}
		}
	}

	if (!out_path || out_path[0] == '\0' || strcmp(out_path, "-") == 0) {
		outf = stdout;
	} else {
		outf = fopen(out_path, "w");
		if (!outf) {
			fprintf(stderr, "tess-qbe: cannot open output '%s'\n", out_path);
			return 1;
		}
	}

	if (!in_path || in_path[0] == '\0' || strcmp(in_path, "-") == 0) {
		inf = stdin;
		fname = "-";
	} else {
		inf = fopen(in_path, "r");
		if (!inf) {
			fprintf(stderr, "tess-qbe: cannot open input '%s'\n", in_path);
			if (outf != stdout) fclose(outf);
			return 1;
		}
		fname = in_path;
	}

	parse(inf, (char *)fname, dbgfile, data, func);
	if (inf != stdin) fclose(inf);

	T.emitfin(outf);
	if (outf != stdout) {
		if (fclose(outf) != 0) {
			fprintf(stderr, "tess-qbe: failed closing output '%s'\n", out_path);
			return 1;
		}
	} else {
		fflush(outf);
	}
	return 0;
}
