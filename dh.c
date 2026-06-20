#include <u.h>
#include <libc.h>
#include <mp.h>
#include <libsec.h>
#include <fcall.h>
#include <thread.h>
#include <9p.h>
#include <auth.h>
#include <ip.h>
#include <pool.h>
#include "sshtun.h"

static int dh_server(Conn *, Packet *, mpint *, int);
static void genkeys(Conn *, uchar [], int, mpint *);
static int rsa_verify_sha1(Conn *, uchar *, int, char *, char *, int, char *, int);
static int rsa_verify_sha256(Conn *, uchar *, int, char *, char *, int, char *, int);
static int rsa_verify_sha512(Conn *, uchar *, int, char *, char *, int, char *, int);

/*
 * Second Oakley Group from RFC 2409
 */
static char *group1p =
         "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
         "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
         "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
         "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
         "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381"
         "FFFFFFFFFFFFFFFF";

/*
 * 2048-bit MODP group (id 14) from RFC 3526
*/
static char *group14p =
      "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
      "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
      "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
      "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
      "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
      "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
      "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
      "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
      "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
      "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
      "15728E5A8AACAA68FFFFFFFFFFFFFFFF";


mpint *two, *p1, *p14;
static DSApriv mydsskey;
static RSApriv myrsakey;

void
dh_init(PKA *pkas[])
{
	char *p, *st, *end;
	int fd, n, k;
	char *buf;

	buf = emalloc9p(4096);
	k = 0;
	pkas[k] = nil;
	st = buf;
	end = buf + 4096;
	fmtinstall('M', mpfmt);
	two = strtomp("2", nil, 10, nil);
	p1 = strtomp(group1p, nil, 16, nil);
	p14 = strtomp(group14p, nil, 16, nil);
	/*
	 * this really should be done through factotum
	 */
	p = getenv("rsakey");
	if (p == nil) {
		fd = open("rsakey", OREAD);
		if (fd < 0) {
			fd = open("/mnt/factotum/ctl", OREAD);
			if (fd < 0)
				goto initdss;
		}
		n = read(fd, buf, 4095);
		buf[n] = 0;
		close(fd);
		st = strstr(buf, "proto=rsa");
		if (st == nil)
			goto initdss;
		end = st;
		for (; st > buf && *st != '\n'; --st) ;
		for (; end < buf+4096 && *end != '\n'; ++end) ;
	}
	else {
		strncpy(buf, p, 4095);
		remove("/env/rsakey");
	}
	p = strstr(st, " n=");
	if (p == nil || p > end) {
		fprint(2, "No key (n) found\n");
		free(buf);
		return;
	}
	myrsakey.pub.n = strtomp(p+3, nil, 16, nil);
	if (debug > 1)
		fprint(2, "n=%M\n", myrsakey.pub.n);
	p = strstr(st, " ek=");
	if (p == nil || p > end) {
		fprint(2, "No key (ek) found\n");
		free(buf);
		return;
	}
	myrsakey.pub.ek = strtomp(p+4, nil, 16, nil);
	if (debug > 1)
		fprint(2, "ek=%M\n", myrsakey.pub.ek);
	p = strstr(st, " !dk=");
	if (p == nil) {
		p = strstr(st, "!dk?");
		pkas[k++] = &rsa_pka;
		pkas[k] = nil;
		if (p == nil || p > end) {
			// fprint(2, "No key (dk) found\n");
			free(buf);
			return;
		}
		else
			goto initdss;
	}
	myrsakey.dk = strtomp(p+5, nil, 16, nil);
	if (debug > 1)
		fprint(2, "dk=%M\n", myrsakey.dk);
	pkas[k++] = &rsa_sha2_512_pka;
	pkas[k++] = &rsa_sha2_256_pka;
	pkas[k++] = &rsa_pka;
	pkas[k] = nil;

initdss:
	p = getenv("dsskey");
	if (p == nil) {
		fd = open("dsskey", OREAD);
		if (fd < 0) {
			fd = open("/mnt/factotum/ctl", OREAD);
			if (fd < 0)
				goto initdss;
		}
		n = read(fd, buf, 4095);
		buf[n] = 0;
		close(fd);
		st = strstr(buf, "proto=dsa");
		if (st == nil) {
			free(buf);
			return;
		}
		end = st;
		for (; st > buf && *st != '\n'; --st) ;
		for (; end < buf+4096 && *end != '\n'; ++end) ;
	}
	else {
		strncpy(buf, p, 4095);
		remove("/env/dsskey");
	}
	p = strstr(buf, " p=");
	if (p == nil || p > end) {
		fprint(2, "No key (p) found\n");
		free(buf);
		return;
	}
	mydsskey.pub.p = strtomp(p+3, nil, 16, nil);
	p = strstr(buf, " q=");
	if (p == nil || p > end) {
		fprint(2, "No key (q) found\n");
		free(buf);
		return;
	}
	mydsskey.pub.q = strtomp(p+3, nil, 16, nil);
	p = strstr(buf, " alpha=");
	if (p == nil || p > end) {
		fprint(2, "No key (g) found\n");
		free(buf);
		return;
	}
	mydsskey.pub.alpha = strtomp(p+7, nil, 16, nil);
	p = strstr(buf, " key=");
	if (p == nil || p > end) {
		fprint(2, "No key (y) found\n");
		free(buf);
		return;
	}
	mydsskey.pub.key = strtomp(p+5, nil, 16, nil);
	pkas[k++] = &dss_pka;
	pkas[k] = nil;
	p = strstr(buf, " !secret=");
	if (p == nil) {
		p = strstr(buf, "!secret?");
		if (p == nil || p > end)
			fprint(2, "No key (x) found\n");
		free(buf);
		return;
	}
	mydsskey.secret = strtomp(p+9, nil, 16, nil);
	free(buf);
}

static Packet *
rsa_ks(Conn *c)
{
	Packet *ks;

	if (myrsakey.pub.ek == nil || myrsakey.pub.n == nil) {
		fprint(2, "No public RSA key info\n");
		return nil;
	}
	ks = new_packet(c);
	add_string(ks, "ssh-rsa");
	add_mp(ks, myrsakey.pub.ek);
	add_mp(ks, myrsakey.pub.n);
	return ks;
}

static uchar sha1der[] = {
	0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e,
	0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14
};
static uchar sha256der[] = {
	0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86,
	0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
	0x00, 0x04, 0x20
};
static uchar sha512der[] = {
	0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86,
	0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
	0x00, 0x04, 0x40
};

static uchar *
rsader(PKA *pka, int *n)
{
	if(strcmp(pka->name, "rsa-sha2-256") == 0){
		*n = sizeof(sha256der);
		return sha256der;
	}
	if(strcmp(pka->name, "rsa-sha2-512") == 0){
		*n = sizeof(sha512der);
		return sha512der;
	}
	*n = sizeof(sha1der);
	return sha1der;
}

static void
mptobefixed(mpint *x, uchar *buf, int n)
{
	uchar *tmp;
	int m;

	memset(buf, 0, n);
	tmp = emalloc9p(n);
	m = mptobe(x, tmp, n, nil);
	if(m > n)
		m = n;
	memmove(buf + n - m, tmp, m);
	free(tmp);
}

static int
emsa_encode(PKA *pka, uchar *m, int nm, uchar *em, int nb)
{
	uchar h[MaxHash], *der;
	int derlen, i, n;

	der = rsader(pka, &derlen);
	pka->hash(m, nm, h, nil);
	n = nb - (derlen + pka->hashlen) - 3;
	if(n < 8)
		return -1;
	i = 0;
	em[i++] = 0;
	em[i++] = 1;
	memset(em + i, 0xff, n);
	i += n;
	em[i++] = 0;
	memmove(em + i, der, derlen);
	i += derlen;
	memmove(em + i, h, pka->hashlen);
	return 0;
}

static Packet *
rsa_sign(Conn *c, PKA *pka, uchar *m, int nm)
{
	AuthRpc *ar;
	Packet *sig;
	mpint *s, *mm;
	int fd, n, nbit;
	uchar hh[SHA1dlen];
	uchar *sstr, *em;

	if (myrsakey.dk) {
		nbit = mpsignif (myrsakey.pub.n);
		n = (nbit + 7) / 8;
		sstr = emalloc9p(n);
		em = emalloc9p(n);
		/* Compute s: RFC 3447 */
		if(emsa_encode(pka, m, nm, em, n) < 0){
			free(sstr);
			free(em);
			return nil;
		}
		mm = betomp(em, n, nil);
		s = mpnew(nbit);
		mpexp(mm, myrsakey.dk, myrsakey.pub.n, s);
		mptobefixed(s, sstr, n);
		mpfree(mm);
		mpfree(s);
		free(em);
	}
	else {
		if(strcmp(pka->name, "ssh-rsa") != 0)
			return nil;
		fd = open("/mnt/factotum/rpc", ORDWR);
		if (fd < 0)
			return nil;
		sha1(m, nm, hh, nil);
		ar = auth_allocrpc(fd);
		if (ar == nil || auth_rpc(ar, "start", "role=sign proto=rsa", 19) != ARok
				|| auth_rpc(ar, "write", hh, SHA1dlen) != ARok
				|| auth_rpc(ar, "read", nil, 0) != ARok) {
			if (debug)
				fprint(2, "got error in factotum: %r\n");
			auth_freerpc(ar);
			close(fd);
			return nil;
		}
		close(fd);
		if (ar->arg == nil)
			return nil;
		sstr = emalloc9p(ar->narg);
		memmove(sstr, ar->arg, ar->narg);
		n = ar->narg;
		auth_freerpc(ar);
	}
	sig = new_packet(c);
	add_string(sig, pka->name);
	add_block(sig, sstr, n);
	free(sstr);
	return sig;
}

/*
 * 0 - If factotum failed, e.g. no key
 * 1 - If key is verified
 * -1 - If factotum found a key, but the verification fails
 */
static int
rsa_verify_sig(PKA *pka, RSApub *key, uchar *m, int nm, char *sigblob, int nsigblob)
{
	mpint *s, *mm;
	uchar *em, *want;
	int n, nbit, retval;

	nbit = mpsignif(key->n);
	if(nbit < 1024 || nbit > 8192 || mpsignif(key->ek) < 2 || mpsignif(key->ek) > 64)
		return 0;
	n = (nbit + 7) / 8;
	if(nsigblob <= 0 || nsigblob > n)
		return 0;
	em = emalloc9p(n);
	want = emalloc9p(n);
	if(emsa_encode(pka, m, nm, want, n) < 0){
		free(em);
		free(want);
		return 0;
	}
	s = betomp((uchar*)sigblob, nsigblob, nil);
	if(mpcmp(s, key->n) >= 0){
		mpfree(s);
		free(em);
		free(want);
		return 0;
	}
	mm = mpnew(mpsignif(key->n));
	mpexp(s, key->ek, key->n, mm);
	mptobefixed(mm, em, n);
	retval = memcmp(em, want, n) == 0;
	mpfree(s);
	mpfree(mm);
	free(em);
	free(want);
	return retval;
}

static int
get_string_raw(uchar **qp, uchar *end, uchar **data, int *ndata)
{
	uchar *q;
	ulong n;

	q = *qp;
	if(end - q < 4)
		return -1;
	n = nhgetl(q);
	q += 4;
	if(n > end - q)
		return -1;
	*data = q;
	if(ndata)
		*ndata = n;
	*qp = q + n;
	return 0;
}

static int
get_mp_checked(uchar **qp, uchar *end, mpint **mp)
{
	uchar *data;
	int n;

	if(get_string_raw(qp, end, &data, &n) < 0)
		return -1;
	*mp = betomp(data, n, nil);
	if(*mp == nil)
		return -1;
	return 0;
}

static int
rsa_key_from_blob(char *blob, int nblob, RSApub *key)
{
	uchar *q, *end;
	uchar *data;
	int n;

	key->ek = nil;
	key->n = nil;
	q = (uchar*)blob;
	end = q + nblob;
	if(get_string_raw(&q, end, &data, &n) < 0 || n != 7 || memcmp(data, "ssh-rsa", 7) != 0)
		goto fail;
	if(get_mp_checked(&q, end, &key->ek) < 0)
		goto fail;
	if(get_mp_checked(&q, end, &key->n) < 0)
		goto fail;
	if(q != end)
		goto fail;
	return 0;
fail:
	if(key->ek != nil)
		mpfree(key->ek);
	if(key->n != nil)
		mpfree(key->n);
	key->ek = nil;
	key->n = nil;
	return -1;
}

static char *
field(char *line, char *name)
{
	char *p;
	int n;

	n = strlen(name);
	for(p = line; *p; p++)
		if((p == line || p[-1] == ' ' || p[-1] == '\t')
		&& strncmp(p, name, n) == 0 && p[n] == '=')
			return p + n + 1;
	return nil;
}

static int
fieldeq(char *line, char *name, char *value)
{
	char *p, *e;

	p = field(line, name);
	if(p == nil)
		return 0;
	for(e = p; *e && *e != ' ' && *e != '\t'; e++)
		;
	return strlen(value) == e - p && memcmp(p, value, e - p) == 0;
}

static int
rsa_key_authorized(char *user, RSApub *key)
{
	char *buf, *st, *next, *p;
	int fd, n, ok;
	mpint *ek, *mod;

	fd = open("/mnt/factotum/ctl", OREAD);
	if(fd < 0)
		return 0;
	buf = emalloc9p(65536);
	n = read(fd, buf, 65535);
	close(fd);
	if(n <= 0){
		free(buf);
		return 0;
	}
	buf[n] = 0;
	ok = 0;
	for(st = buf; *st; st = next){
		next = strchr(st, '\n');
		if(next != nil)
			*next++ = 0;
		else
			next = st + strlen(st);
		if(!fieldeq(st, "proto", "rsa") || !fieldeq(st, "role", "verify") || !fieldeq(st, "user", user))
			continue;
		p = field(st, "ek");
		if(p == nil)
			continue;
		ek = strtomp(p, nil, 16, nil);
		p = field(st, "n");
		if(p == nil){
			if(ek != nil)
				mpfree(ek);
			continue;
		}
		mod = strtomp(p, nil, 16, nil);
		if(ek != nil && mod != nil && mpcmp(ek, key->ek) == 0 && mpcmp(mod, key->n) == 0)
			ok = 1;
		if(ek != nil)
			mpfree(ek);
		if(mod != nil)
			mpfree(mod);
		if(ok)
			break;
	}
	free(buf);
	return ok;
}

static int
rsa_verify_alg(Conn *c, uchar *m, int nm, char *user, char *sig, int nsig, char *keyblob, int nkeyblob, PKA *pka)
{
	AuthRpc *ar;
	char *p;
	int fd, n, nalg, retval;
	uchar hh[SHA1dlen];
	uchar *q, *end, *data;
	RSApub key;
	char *buf;

	buf = emalloc9p(256);
	if (debug)
		fprint(2, "In rsa_verify for connection: %d\n", c->id);
	retval = 1;
	q = (uchar*)sig;
	end = q + nsig;
	if(get_string_raw(&q, end, &data, &nalg) < 0 || nalg >= 256){
		free(buf);
		return 0;
	}
	memmove(buf, data, nalg);
	buf[nalg] = 0;
	if(strcmp(buf, pka->name) != 0){
		free(buf);
		return 0;
	}
	if(get_string_raw(&q, end, &data, &n) < 0 || q != end){
		free(buf);
		return 0;
	}
	if(keyblob != nil && rsa_key_from_blob(keyblob, nkeyblob, &key) == 0){
		if(user == nil || rsa_key_authorized(user, &key))
			retval = rsa_verify_sig(pka, &key, m, nm, (char*)data, n);
		else
			retval = 0;
		mpfree(key.ek);
		mpfree(key.n);
		free(buf);
		return retval;
	}
	if(strcmp(pka->name, "ssh-rsa") != 0){
		free(buf);
		return 0;
	}
		fd = open("/mnt/factotum/rpc", ORDWR);
		if (fd < 0) {
			if (debug)
				fprint(2, "Could not open factotum RPC: %r\n");
			free(buf);
			return 0;
		}
		sha1(m, nm, hh, nil);
		if (user != nil)
			p = smprint("role=verify proto=rsa user=%s", user);
		else
			p = smprint("role=verify proto=rsa sys=%s", c->remote);
		ar = auth_allocrpc(fd);
		if (ar == nil || auth_rpc(ar, "start", p, strlen(p)) != ARok
				|| auth_rpc(ar, "write", hh, SHA1dlen) != ARok
				|| auth_rpc(ar, "write", data, n) != ARok
				|| auth_rpc(ar, "read", nil, 0) != ARok) {
			if (debug)
				fprint(2, "got error in factotum: %r\n");
			auth_freerpc(ar);
			free(p);
			close(fd);
			free(buf);
			return 0;
		}
		if (debug)
			fprint(2, "Factotum returned %s\n", ar->ibuf);
		if (strstr(ar->ibuf, "does not verify"))
			retval = -1;
		if (ar != nil)
		auth_freerpc(ar);
		free(p);
		close(fd);
		free(buf);
		return retval;
}

static int
rsa_verify_sha1(Conn *c, uchar *m, int nm, char *user, char *sig, int nsig, char *keyblob, int nkeyblob)
{
	return rsa_verify_alg(c, m, nm, user, sig, nsig, keyblob, nkeyblob, &rsa_pka);
}

static int
rsa_verify_sha256(Conn *c, uchar *m, int nm, char *user, char *sig, int nsig, char *keyblob, int nkeyblob)
{
	return rsa_verify_alg(c, m, nm, user, sig, nsig, keyblob, nkeyblob, &rsa_sha2_256_pka);
}

static int
rsa_verify_sha512(Conn *c, uchar *m, int nm, char *user, char *sig, int nsig, char *keyblob, int nkeyblob)
{
	return rsa_verify_alg(c, m, nm, user, sig, nsig, keyblob, nkeyblob, &rsa_sha2_512_pka);
}

static Packet *
dss_ks(Conn *c)
{
	Packet *ks;

	if (mydsskey.pub.p == nil)
		return nil;
	ks = new_packet(c);
	add_string(ks, "ssh-dss");
	add_mp(ks, mydsskey.pub.p);
	add_mp(ks, mydsskey.pub.q);
	add_mp(ks, mydsskey.pub.alpha);
	add_mp(ks, mydsskey.pub.key);
	return ks;
}

static Packet *
dss_sign(Conn *c, PKA *pka, uchar *m, int nm)
{
	AuthRpc *ar;
	DSAsig *s;
	Packet *sig;
	mpint *mm;
	int fd;
	uchar sstr[2*SHA1dlen];

	sha1(m, nm, sstr, nil);
	sig = new_packet(c);
	add_string(sig, pka->name);
	if (mydsskey.secret) {
		mm = betomp(sstr, SHA1dlen, nil);
		s = dsasign(&mydsskey, mm);
		mptobe(s->r, sstr, SHA1dlen, nil);
		mptobe(s->s, sstr+SHA1dlen, SHA1dlen, nil);
		dsasigfree(s);
		mpfree(mm);
	}
	else {
		fd = open("/mnt/factotum/rpc", ORDWR);
		if (fd < 0)
			return nil;
		ar = auth_allocrpc(fd);
		if (ar == nil || auth_rpc(ar, "start", "role=sign proto=dsa", 19) != ARok
				|| auth_rpc(ar, "write", sstr, SHA1dlen) != ARok
				|| auth_rpc(ar, "read", nil, 0) != ARok) {
			if (debug)
				fprint(2, "got error in factotum: %r\n");
			auth_freerpc(ar);
			close(fd);
			return nil;
		}
		close(fd);
		memmove(sstr, ar->arg, ar->narg);
		auth_freerpc(ar);
	}
	add_block(sig, sstr, 2*SHA1dlen);
	return sig;
}

static int
dss_verify(Conn *c, uchar *m, int nm, char *user, char *sig, int nsig, char *, int)
{
	if (debug)
		fprint(2, "In dss_verify for connection: %d\n", c->id);
	USED(c);
	USED(m);
	USED(nm);
	USED(user);
	USED(sig);
	USED(nsig);
	return 0;
}

static int
dh_server1(Conn *c, Packet *pack1)
{
	return dh_server(c, pack1, p1, 1024);
}

static int
dh_server14(Conn *c, Packet *pack1)
{
	return dh_server(c, pack1, p14, 2048);
}

static int
dh_server(Conn *c, Packet *pack1, mpint *grp, int nbit)
{
	Packet *pack2, *ks, *sig;
	mpint *y, *e, *f, *k;
	int hlen, n;
	uchar h[MaxHash];

	qlock(&c->l);
	hlen = kexes[c->kexalg]->hashlen;
	f = mpnew(nbit);
	k = mpnew(nbit);
	/* Compute f: RFC4253 */
	y = mprand(nbit / 8, genrandom, nil);
	if (debug > 1)
		fprint(2, "y=%M\n", y);
	mpexp(two, y, grp, f);
	if (debug > 1)
		fprint(2, "f=%M\n", f);
	/* Compute k: RFC4253 */
	if (debug > 1)
		dump_packet(pack1);
	e = get_mp(pack1->payload+1);
	if (debug > 1)
		fprint(2, "e=%M\n", e);
	mpexp(e, y, grp, k);
	if (debug > 1)
		fprint(2, "k=%M\n", k);
	/* Compute H: RFC 4253 */
	pack2 = new_packet(c);
	if (debug)
		fprint(2, "ID strings: %s---%s\n", c->otherid, MYID);
	add_string(pack2, c->otherid);
	add_string(pack2, MYID);
	if (debug > 1) {
		fprint(2, "received kexinit:");
		dump_packet(c->rkexinit);
		fprint(2, "\nsent kexinit:");
		dump_packet(c->skexinit);
	}
	add_block(pack2, c->rkexinit->payload, c->rkexinit->rlength - 1);
	add_block(pack2, c->skexinit->payload, c->skexinit->rlength - c->skexinit->pad_len - 1);
	ks = pkas[c->pkalg]->ks(c);
	if (ks == nil) {
		free(pack2);
		mpfree(y);
		mpfree(e);
		mpfree(f);
		mpfree(k);
		return -1;
	}
	add_block(pack2, ks->payload, ks->rlength - 1);
	add_mp(pack2, e);
	add_mp(pack2, f);
	add_mp(pack2, k);
	kexes[c->kexalg]->hash(pack2->payload, pack2->rlength - 1, h, nil);
	if (c->got_sessid == 0) {
		memmove(c->sessid, h, hlen);
		c->sessid_len = hlen;
		c->got_sessid = 1;
	}
	sig = pkas[c->pkalg]->sign(c, pkas[c->pkalg], h, hlen);
	if (sig == nil) {
		fprint(2, "Failed to generate signature\n");
		mpfree(f);
		mpfree(e);
		mpfree(k);
		mpfree(y);
		free(sig);
		free(ks);
		free(pack2);
		qunlock(&c->l);
		return -1;
	}
	/* Send (K_s || f || s) to client: RFC4253 */
	init_packet(pack2);
	pack2->c = c;
	add_byte(pack2, SSH_MSG_KEXDH_REPLY);
	add_block(pack2, ks->payload, ks->rlength - 1);
	add_mp(pack2, f);
	add_block(pack2, sig->payload, sig->rlength - 1);
	if (debug)
		dump_packet(pack2);
	n = finish_packet(pack2);
	if (debug > 1) {
		fprint(2, "Writing %d bytes: len:%d\n", n, nhgetl(pack2->nlength));
		dump_packet(pack2);
	}
	iowrite(c->dio, c->datafd, pack2->nlength, n);

	genkeys(c, h, hlen, k);

	/* Send SSH_MSG_NEWKEYS */
	init_packet(pack2);
	pack2->c = c;
	add_byte(pack2, SSH_MSG_NEWKEYS);
	n = finish_packet(pack2);
	iowrite(c->dio, c->datafd, pack2->nlength, n);

	mpfree(f);
	mpfree(e);
	mpfree(k);
	mpfree(y);
	free(sig);
	free(ks);
	free(pack2);
	qunlock(&c->l);
	return 0;
}

static int
dh_client11(Conn *c, Packet *)
{
	Packet *p;
	int n;

	if (c->e)
		mpfree(c->e);
	c->e = mpnew(1024);
	/* Compute e: RFC4253 */
	if (c->x)
		mpfree(c->x);
	c->x = mprand(128, genrandom, nil);
	mpexp(two, c->x, p1, c->e);
	p = new_packet(c);
	add_byte(p, SSH_MSG_KEXDH_INIT);
	add_mp(p, c->e);
	n = finish_packet(p);
	iowrite(c->dio, c->datafd, p->nlength, n);
	free(p);
	return 0;
}

static int
dh_client12(Conn *c, Packet *p)
{
	Packet *ks, *sig, *pack2;
	RSApub *srvkey;
	mpint *f, *k;
	char *newkey, *r, *home;
	uchar *q;
	int hlen, n, fd, retval;
	uchar h[MaxHash];
	char buf[10];

	hlen = kexes[c->kexalg]->hashlen;
	ks = new_packet(c);
	sig = new_packet(c);
	pack2 = new_packet(c);
	q = get_string(p, p->payload+1, (char *)ks->payload, 35000, &n);
	ks->rlength = n + 1;
	f = get_mp(q);
	q += nhgetl(q) + 4;
	get_string(p, q, (char *)sig->payload, 35000, &n);
	sig->rlength = n;
	k = mpnew(1024);
	mpexp(f, c->x, p1, k);
	/* Compute H: RFC 4253 */
	init_packet(pack2);
	pack2->c = c;
	if (debug > 1)
		fprint(2, "ID strings: %s---%s\n", c->otherid, MYID);
	add_string(pack2, MYID);
	add_string(pack2, c->otherid);
	if (debug > 1) {
		fprint(2, "received kexinit:");
		dump_packet(c->rkexinit);
		fprint(2, "\nsent kexinit:");
		dump_packet(c->skexinit);
	}
	add_block(pack2, c->skexinit->payload, c->skexinit->rlength - c->skexinit->pad_len - 1);
	add_block(pack2, c->rkexinit->payload, c->rkexinit->rlength - 1);
	add_block(pack2, ks->payload, ks->rlength - 1);
	add_mp(pack2, c->e);
	add_mp(pack2, f);
	add_mp(pack2, k);
	kexes[c->kexalg]->hash(pack2->payload, pack2->rlength - 1, h, nil);
	mpfree(f);
	if (c->got_sessid == 0) {
		memmove(c->sessid, h, hlen);
		c->sessid_len = hlen;
		c->got_sessid = 1;
	}
	if (debug)
		fprint(2, "Verifying server signature\n");
	q = get_string(ks, ks->payload, buf, 10, nil);
	srvkey = emalloc9p(sizeof (RSApub));
	srvkey->ek = get_mp(q);
	q += nhgetl(q) + 4;
	srvkey->n = get_mp(q);
	retval = 0;
	if (findkey("/sys/lib/ssh/keyring", c->remote, srvkey) != KeyOk) {
		home = getenv("home");
		if (home == nil) {
			newkey = "No home directory for key file";
			if (keymbox.msg)
				free(keymbox.msg);
			keymbox.msg = smprint("b%04ld%s", strlen(newkey), newkey);
			nbsendul(keymbox.mchan, 1);
			mpfree(srvkey->ek);
			mpfree(srvkey->n);
			mpfree(k);
			free(ks);
			free(sig);
			free(pack2);
			free(srvkey);
			return -1;
		}
		r = smprint("%s/lib/keyring", home);
		free(home);
		if ((n = findkey(r, c->remote, srvkey)) != KeyOk) {
			newkey = smprint("ek=%M n=%M", srvkey->ek, srvkey->n);
			if (keymbox.msg)
				free(keymbox.msg);
			if (n == NoKeyFile || n == NoKey)
				keymbox.msg = smprint("c%04ld%s", strlen(newkey), newkey);
			else
				keymbox.msg = smprint("b%04ld%s", strlen(newkey), newkey);
			free(newkey);
			nbsendul(keymbox.mchan, 1);
			recvul(keymbox.mchan);
			if (keymbox.msg == nil || keymbox.msg[0] == 'n') {
				free(keymbox.msg);
				keymbox.msg = nil;
				newkey = "Server key reject";
				keymbox.msg = smprint("f%04ld%s", strlen(newkey), newkey);
				nbsendul(keymbox.mchan, 1);
				free(r);
				mpfree(k);
				mpfree(srvkey->ek);
				mpfree(srvkey->n);
				free(ks);
				free(sig);
				free(pack2);
				free(srvkey);
				return -1;
			}
			else {
				if (debug)
					fprint(2, "Adding key\n");
				if (keymbox.msg[0] == 'y')
					appendkey(r, c->remote, srvkey);
				else if (keymbox.msg[0] == 'r')
					replacekey(r, c->remote, srvkey);
			}
		}
		free(r);
	}
	newkey = smprint("key proto=rsa role=verify sys=%s size=%d ek=%M n=%M",
		c->remote, mpsignif (srvkey->n), srvkey->ek, srvkey->n);
	fd = open("/mnt/factotum/ctl", OWRITE);
	if (fd >= 0) {
		write(fd, newkey, strlen(newkey));
		close(fd);
	}
	else
		if (debug)
			fprint(2, "Factotum open failed: %r\n");
	free(newkey);
	mpfree(srvkey->ek);
	mpfree(srvkey->n);
	if (keymbox.msg)
		free(keymbox.msg);
	keymbox.msg = nil;
	n = pkas[c->pkalg]->verify(c, h, hlen, nil, (char *)sig->payload, sig->rlength, (char *)ks->payload, ks->rlength - 1);
	newkey = smprint("delkey proto=rsa role=verify sys=%s", c->remote);
	fd = open("/mnt/factotum/ctl", OWRITE);
	if (fd >= 0) {
		write(fd, newkey, strlen(newkey));
		close(fd);
	}
	free(newkey);
	switch (n) {
	case -1:
		newkey = "Signature verifcation failed";
		keymbox.msg = smprint("f%04ld%s", strlen(newkey), newkey);
		retval = -1;
		break;
	case 1:
		keymbox.msg = smprint("o0000");
		break;
	case 0:
		newkey = "Key verification dialog failed";
		keymbox.msg = smprint("f%04ld%s", strlen(newkey), newkey);
		retval = -1;
		break;
	}
	nbsendul(keymbox.mchan, 1);
	if (retval == 0)
		genkeys(c, h, hlen, k);
	mpfree(k);
	free(ks);
	free(sig);
	free(pack2);
	free(srvkey);
	return retval;
}

static int
dh_client141(Conn *c, Packet *)
{
	Packet *p;
	mpint *e, *x;
	int n;

	e = mpnew(2048);
	/* Compute e: RFC4253 */
	x = mprand(256, genrandom, nil);
	mpexp(two, x, p14, e);
	p = new_packet(c);
	add_byte(p, SSH_MSG_KEXDH_INIT);
	add_mp(p, e);
	n = finish_packet(p);
	iowrite(c->dio, c->datafd, p->nlength, n);
	free(p);
	mpfree(e);
	mpfree(x);
	return 0;
}

static int
dh_client142(Conn *, Packet *)
{
	return 0;
}

static void
derivekey(Conn *c, mpint *k, uchar h[], int hlen, char letter, uchar *out, int nout)
{
	Packet *p;
	uchar digest[MaxHash];
	int m, n;

	p = new_packet(c);
	n = 0;
	init_packet(p);
	add_mp(p, k);
	add_packet(p, h, hlen);
	add_byte(p, letter);
	add_packet(p, c->sessid, c->sessid_len);
	kexes[c->kexalg]->hash(p->payload, p->rlength - 1, digest, nil);
	m = hlen;
	if(m > nout - n)
		m = nout - n;
	memmove(out + n, digest, m);
	n += m;
	while(n < nout){
		init_packet(p);
		add_mp(p, k);
		add_packet(p, h, hlen);
		add_packet(p, out, n);
		kexes[c->kexalg]->hash(p->payload, p->rlength - 1, digest, nil);
		m = hlen;
		if(m > nout - n)
			m = nout - n;
		memmove(out + n, digest, m);
		n += m;
	}
	free(p);
}

static void
genkeys(Conn *c, uchar h[], int hlen, mpint *k)
{
	char buf[2*MaxHash + 1], *bp, *be;
	int n;

	derivekey(c, k, h, hlen, 'A', c->nc2siv, MaxHash);
	derivekey(c, k, h, hlen, 'B', c->ns2civ, MaxHash);
	derivekey(c, k, h, hlen, 'C', c->nc2sek, MaxHash);
	derivekey(c, k, h, hlen, 'D', c->ns2cek, MaxHash);
	derivekey(c, k, h, hlen, 'E', c->nc2sik, MaxHash);
	derivekey(c, k, h, hlen, 'F', c->ns2cik, MaxHash);
	if (debug > 1) {
		be = buf + sizeof(buf);
		fprint(2, "Client to server IV:\n");
		for (n = 0, bp = buf; n < hlen; ++n) bp = seprint(bp, be, "%02x", c->nc2siv[n]);
		fprint(2, "%s\n", buf);
		fprint(2, "Server to client IV:\n");
		for (n = 0, bp = buf; n < hlen; ++n) bp = seprint(bp, be, "%02x", c->ns2civ[n]);
		fprint(2, "%s\n", buf);
	}
}

Kex dh1sha1 = {
	"diffie-hellman-group1-sha1",
	SHA1dlen,
	sha1,
	dh_server1,
	dh_client11,
	dh_client12
};

Kex dh14sha1 = {
	"diffie-hellman-group14-sha1",
	SHA1dlen,
	sha1,
	dh_server14,
	dh_client141,
	dh_client142
};

Kex dh14sha256 = {
	"diffie-hellman-group14-sha256",
	SHA2_256dlen,
	sha2_256,
	dh_server14,
	dh_client141,
	dh_client142
};

PKA rsa_pka = {
	"ssh-rsa",
	SHA1dlen,
	sha1,
	rsa_ks,
	rsa_sign,
	rsa_verify_sha1
};

PKA rsa_sha2_256_pka = {
	"rsa-sha2-256",
	SHA2_256dlen,
	sha2_256,
	rsa_ks,
	rsa_sign,
	rsa_verify_sha256
};

PKA rsa_sha2_512_pka = {
	"rsa-sha2-512",
	SHA2_512dlen,
	sha2_512,
	rsa_ks,
	rsa_sign,
	rsa_verify_sha512
};

PKA dss_pka = {
	"ssh-dss",
	SHA1dlen,
	sha1,
	dss_ks,
	dss_sign,
	dss_verify
};
