</$objtype/mkfile
HFILES=sshtun.h
TARG=\
	sshtun\
	sshsession\
	ssh\
	rsa2ssh2\
	ssh2key
CIPHEROFILES=\
	cipher3des.$O\
	cipherblowfish.$O\
	cipherrc4.$O\
	cipheraes.$O
FSOFILES=\
	dh.$O\
	pubkey.$O\
	transport.$O
BIN=/$objtype/bin
PROGS=${TARG:%=$O.%}
UPDATE=\
	mkfile\
	$HFILES\
	${FSOFILES:%.$O=%.c}\
	${CIPHEROFILES:%.$O=%.c}\
	${TARG:%=%.c}

none:VQ:
	echo usage: mk all, install, clean

all:V: $PROGS

cipher3des.$O: cipher3des.c $HFILES
	$CC $CFLAGS cipher3des.c

cipherblowfish.$O: cipherblowfish.c $HFILES
	$CC $CFLAGS cipherblowfish.c

cipherrc4.$O: cipherrc4.c $HFILES
	$CC $CFLAGS cipherrc4.c

cipheraes.$O: cipheraes.c $HFILES
	$CC $CFLAGS cipheraes.c

dh.$O: dh.c $HFILES
	$CC $CFLAGS dh.c

pubkey.$O: pubkey.c $HFILES
	$CC $CFLAGS pubkey.c

transport.$O: transport.c $HFILES
	$CC $CFLAGS transport.c

sshtun.$O: sshtun.c $HFILES
	$CC $CFLAGS sshtun.c

sshsession.$O: sshsession.c
	$CC $CFLAGS sshsession.c

ssh.$O: ssh.c
	$CC $CFLAGS ssh.c

dial.$O: dial.c
	$CC $CFLAGS dial.c

rsa2ssh2.$O: rsa2ssh2.c
	$CC $CFLAGS rsa2ssh2.c

ssh2key.$O: ssh2key.c
	$CC $CFLAGS ssh2key.c

$O.sshtun: sshtun.$O $CIPHEROFILES $FSOFILES
	$LD $LDFLAGS -o $target $prereq

$O.sshsession: sshsession.$O
	$LD $LDFLAGS -o $target $prereq

$O.ssh: ssh.$O dial.$O
	$LD $LDFLAGS -o $target $prereq

$O.rsa2ssh2: rsa2ssh2.$O transport.$O
	$LD $LDFLAGS -o $target $prereq

$O.ssh2key: ssh2key.$O transport.$O
	$LD $LDFLAGS -o $target $prereq

install:V: all
	cp $O.sshtun $BIN/sshtun
	cp $O.sshsession $BIN/aux/sshsession
	cp $O.sshsession $BIN/sshsession

clean:V:
	rm -f *.[$OS] [$OS].??* $PROGS
