#include <u.h>
#include <libc.h>
#include <mp.h>
#include <fcall.h>
#include <thread.h>
#include <9p.h>
#include <libsec.h>
#include "sshtun.h"

static QLock aeslock;

struct CipherState
{
	AESstate state;
};

static CipherState *
initaes(Conn *c, int dir, int bits)
{
	CipherState *cs;

	qlock(&aeslock);
	cs = emalloc9p(sizeof(CipherState));
	if(dir){
		setupAESstate(&cs->state, c->s2cek, bits/8, c->s2civ);
	}
	else{
		setupAESstate(&cs->state, c->c2sek, bits/8, c->c2siv);
	}
	qunlock(&aeslock);
	return cs;
}

static CipherState*
initaes128(Conn *c, int dir)
{
	return initaes(c, dir, 128);
}

static CipherState*
initaes192(Conn *c, int dir)
{
	return initaes(c, dir, 192);
}

static CipherState*
initaes256(Conn *c, int dir)
{
	return initaes(c, dir, 256);
}

static void
inctr(uchar *ctr)
{
	int i;

	for(i = AESbsize - 1; i >= 0; i--)
		if(++ctr[i] != 0)
			break;
}

static void
encryptaes(CipherState *cs, uchar *buf, int nbuf)
{
	if(cs->state.setup != 0xcafebabe || cs->state.rounds > AESmaxrounds)
		return;
	qlock(&aeslock);
	aesCBCencrypt(buf, nbuf, &cs->state);
	qunlock(&aeslock);
}

static void
decryptaes(CipherState *cs, uchar *buf, int nbuf)
{
	if(cs->state.setup != 0xcafebabe || cs->state.rounds > AESmaxrounds)
		return;
	qlock(&aeslock);
	aesCBCdecrypt(buf, nbuf, &cs->state);
	qunlock(&aeslock);
}

static void
cryptaesctr(CipherState *cs, uchar *buf, int nbuf)
{
	uchar stream[AESbsize];
	int i, n;

	if(cs->state.setup != 0xcafebabe || cs->state.rounds > AESmaxrounds)
		return;
	qlock(&aeslock);
	while(nbuf > 0){
		aes_encrypt(cs->state.ekey, cs->state.rounds, cs->state.ivec, stream);
		n = nbuf < AESbsize ? nbuf : AESbsize;
		for(i = 0; i < n; i++)
			buf[i] ^= stream[i];
		buf += n;
		nbuf -= n;
		inctr(cs->state.ivec);
	}
	qunlock(&aeslock);
}

Cipher cipheraes128 =
{
	"aes128-cbc",
	AESbsize,
	initaes128,
	encryptaes,
	decryptaes,
};

Cipher cipheraes192 =
{
	"aes192-cbc",
	AESbsize,
	initaes192,
	encryptaes,
	decryptaes,
};

Cipher cipheraes256 =
{
	"aes256-cbc",
	AESbsize,
	initaes256,
	encryptaes,
	decryptaes,
};

Cipher cipheraes128ctr =
{
	"aes128-ctr",
	AESbsize,
	initaes128,
	cryptaesctr,
	cryptaesctr,
};

Cipher cipheraes256ctr =
{
	"aes256-ctr",
	AESbsize,
	initaes256,
	cryptaesctr,
	cryptaesctr,
};
