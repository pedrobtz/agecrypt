#include "common.h"
#include "base64.h"
#include "util.h"
#include "io.h"
#include "memio.h"   /* package-only: ageread()/agewrite() */

#define RECINITLEN 512
#define UNCHECKED  2

const char armorfirst[36] = "-----BEGIN AGE ENCRYPTED FILE-----\n";
const char armorlast[34]  = "-----END AGE ENCRYPTED FILE-----\n";
/*
 * Armor layout limits, as the age spec and the reference implementation set
 * them: body lines hold at most ALINECOLS base64 characters, a line may end in
 * LF or CRLF, and whitespace may surround the armor, as the reference
 * implementation (age 1.4.0, armor.NewReader) bounds it: whole lines of it
 * before the BEGIN line, at most AWHITEMAX bytes counted without the CR of a
 * CRLF, and fewer than AWHITEMAX bytes after the END line. Whitespace is
 * space, \t, \n, \v, \f and \r.
 */
#define ALINECOLS 64
#define AWHITEMAX 1024
/*
 * compile-time check: the probe (whitespace plus BEGIN line) fits the buffers.
 * Uncounted CRs let the whitespace span up to 2 * AWHITEMAX bytes.
 */
typedef char armorprobe_fits[(2 * AWHITEMAX + sizeof(armorfirst) + 1 <= IOABUFREADSIZE &&
	IOABUFREADSIZE <= IOBUFSIZE) ? 1 : -1];

static ssize awrite(Obuf *b, void *buf, usize nbytes);
static ssize aflush(Obuf *b);
static void recappend(Ibuf *b, void *buf, usize len);
static ssize readall(int fd, void *buf, usize nbytes, int *eof);
static int isarmor(Ibuf *b);
static int awhite(uchar c);
static int afill(Ibuf *b);
static int aline(Ibuf *b, uchar *line, usize *len);
static int atrail(Ibuf *b);
static ssize aread(Ibuf *b, void *buf, usize nbytes);

ssize
bwrite(Obuf *b, void *buf, usize nbytes)
{
	usize rest, c;
	ssize ret;

	if(b->isarmor)
		return awrite(b, buf, nbytes);
	rest = IOBUFSIZE - b->cur;
	c = (rest > nbytes) ? nbytes : rest;
	memcpy(b->buf.buf + b->cur, buf, c);
	b->cur += c;
	if(rest > nbytes) {
		return 0;
	} else {
		ret = bflush(b);
		if(ret == -1)
			return -1;
		return writeall(b->fd, (uchar *)buf + c, nbytes - c);
	}
}

static ssize
awrite(Obuf *b, void *buf, usize nbytes)
{
	usize rest, c;
	ssize r;

	while(nbytes > 0) {
		rest = sizeof(b->buf.abuf) - b->cur;
		c = (rest > nbytes) ? nbytes : rest; 
		memcpy(b->buf.abuf + b->cur, buf, c);
		buf = (char *)buf + c;
		b->cur += c;
		nbytes -= c;
		if(b->cur == sizeof(b->buf.abuf)) {
			r = aflush(b);
			if(r == -1)
				return -1;
		}
	}
	return 1;
}

static ssize
aflush(Obuf *b)
{
	uchar buf[IOABUFSIZE];
	usize outlen;
	ssize r;

	if(b->cur == 0)
		return 0;
	base64encode(b->buf.abuf, buf, b->cur, &outlen, 1);
	r = writeall(b->fd, buf, outlen);
	b->cur = 0;
	return r;
}

ssize
bflush(Obuf *b)
{
	ssize r;

	if(b->isarmor)
		return aflush(b);
	if(b->cur == 0)
		return 0;
	r = writeall(b->fd, b->buf.buf, b->cur);
	b->cur = 0;
	return r;
}

static ssize
readall(int fd, void *buf, usize nbytes, int *eof)
{
	ssize nr, total = 0;

	while(nbytes > 0) {
		nr = ageread(fd, buf, nbytes);
		if(nr < 0)
			return nr;
		if(nr == 0) {
			*eof = 1;
			return total;
		}
		nbytes -= nr;
		total += nr;
		buf = (char *)buf + nr;
	}
	return total;
}

/*
 * Probe the start of the input. Reads up to IOABUFREADSIZE bytes into b->buf.
 * If they are optional whitespace followed by the BEGIN line (LF or CRLF),
 * the input is armored: the bytes after the BEGIN line move to the armor
 * buffer and b->buf is emptied. Otherwise they stay in b->buf as binary input.
 */
static int
isarmor(Ibuf *b)
{
	ssize nr;
	usize i, hl, rest, sol, ws;
	int eof = 0;

	nr = readall(b->fd, b->buf, IOABUFREADSIZE, &eof);
	if(nr == -1)
		return -1;
	b->size = nr;
	b->eof = eof;
	/*
	 * Skip whole lines of whitespace. `ws` counts them as the reference
	 * does: each line without one CR before its LF, plus the LF. The BEGIN
	 * line must start a line: whitespace before it on the same line is not
	 * armor.
	 */
	sol = ws = 0;
	for(i = 0; i < (usize)nr && awhite(b->buf[i]); i++) {
		if(b->buf[i] == '\r' && i + 1 < (usize)nr && b->buf[i + 1] == '\n')
			continue;
		if(++ws > AWHITEMAX)            /* only grows by the line's LF */
			return 0;
		if(b->buf[i] == '\n')
			sol = i + 1;
	}
	if(i != sol)
		return 0;
	hl = sizeof(armorfirst) - 2;            /* BEGIN line without its \n */
	if((usize)nr - i < hl + 1 || memcmp(b->buf + i, armorfirst, hl) != 0)
		return 0;
	i += hl;
	if(b->buf[i] == '\r' && i + 1 < (usize)nr)
		i++;
	if(b->buf[i] != '\n')
		return 0;
	i++;
	rest = (usize)nr - i;
	memmove(b->abuf, b->buf + i, rest);
	b->acur = 0;
	b->asize = rest;
	b->aeof = eof;
	b->size = b->cur = 0;
	b->eof = 0;
	return 1;
}

void
ibinit(Ibuf *b, int fd)
{
	b->size = b->cur = 0;
	b->asize = b->acur = 0;
	b->aeof = b->adone = b->alast = b->alines = 0;
	b->eof = 0;
	b->fd = fd;
	b->recording = 1;
	b->recfail = NULL;
	b->rec.len = b->rec.capacity = 0;
	b->isarmor = UNCHECKED;
}

void
ibfree(Ibuf *b)
{
	if(b->rec.capacity > 0) {
		wipe(b->rec.buf, b->rec.capacity);
		free(b->rec.buf);
	}
	wipe(b, sizeof(*b));
}

ssize
bread(Ibuf *b, void *buf, usize nbytes)
{
	usize c, rest;
	usize orig = nbytes;
	ssize nr;

	if(b->isarmor == UNCHECKED) {
		b->isarmor = isarmor(b);
		if(b->isarmor == -1)
			return -1;
	}
	while(nbytes > 0) {
		if(b->cur == b->size) {
			if(b->recording && b->size > 0)
				recappend(b, b->buf, b->size);
			b->cur = b->size = 0;
		}
		if(b->size == 0 && !b->eof) {
			if(b->isarmor)
				nr = aread(b, b->buf, IOBUFSIZE);
			else
				nr = ageread(b->fd, b->buf, IOBUFSIZE);
			if(nr == -1)
				return -1;
			if(nr == -2) {
				eset("armor format error");
				return -1;
			}
			if(nr == 0) {
				b->eof = 1;
				return orig - nbytes;
			}
			b->size = nr;
		}
		rest = b->size - b->cur;
		if(rest == 0 && b->eof)
			break;
		c = (rest > nbytes) ? nbytes : rest;
		memcpy(buf, b->buf + b->cur, c);
		buf = (uchar *)buf + c;
		b->cur += c;
		nbytes -= c;
	}
	return orig - nbytes;
}

static int
awhite(uchar c)
{
	return c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
	       c == '\v' || c == '\f';
}

/* Refill the raw armor buffer. 1 if bytes are available, 0 at EOF, -1 error. */
static int
afill(Ibuf *b)
{
	ssize nr;

	if(b->acur < b->asize)
		return 1;
	if(b->aeof)
		return 0;
	nr = readall(b->fd, b->abuf, sizeof(b->abuf), &b->aeof);
	if(nr == -1)
		return -1;
	b->acur = 0;
	b->asize = nr;
	return nr > 0;
}

/*
 * Read one armor line into `line`, without its LF or CRLF.
 * Returns 1 for a line ended by LF, 2 for a final line ended by EOF,
 * 0 at EOF with nothing read, -1 on a read error and -2 for a line longer
 * than ALINECOLS characters.
 */
static int
aline(Ibuf *b, uchar *line, usize *len)
{
	usize n = 0;
	int r;
	uchar c;

	for(;;) {
		r = afill(b);
		if(r == -1)
			return -1;
		if(r == 0) {
			if(n == 0)
				return 0;
			break;
		}
		c = b->abuf[b->acur++];
		if(c == '\n') {
			r = 1;
			break;
		}
		if(n == ALINECOLS + 1)          /* room for a trailing \r */
			return -2;
		line[n++] = c;
	}
	if(n > 0 && line[n - 1] == '\r')
		n--;
	if(n > ALINECOLS)
		return -2;
	*len = n;
	return r == 1 ? 1 : 2;
}

/* After the END line: fewer than AWHITEMAX whitespace bytes, then EOF. */
static int
atrail(Ibuf *b)
{
	usize n = 0;
	int r;

	for(;;) {
		r = afill(b);
		if(r == -1)
			return -1;
		if(r == 0)
			return 0;
		if(!awhite(b->abuf[b->acur++]) || ++n >= AWHITEMAX)
			return -2;
	}
}

/*
 * Decode armored input into `buf`, a body line at a time. Every body line
 * but the last holds exactly ALINECOLS characters; the last is shorter or
 * full, never empty, and is the only one that may carry padding. The END
 * line follows it, then only whitespace. Returns the bytes decoded, 0 once
 * the END line has been read, -1 on a read error and -2 on a format error.
 */
static ssize
aread(Ibuf *b, void *buf, usize nbytes)
{
	uchar line[ALINECOLS + 2];
	usize len, outlen, out = 0;
	usize endlen = sizeof(armorlast) - 2;    /* END line without its \n */
	int r;

	while(!b->adone && nbytes - out >= ALINECOLS / 4 * 3) {
		r = aline(b, line, &len);
		if(r < 0)
			return r;
		if(r == 0)
			return -2;                  /* no END line */
		if(len == endlen && memcmp(line, armorlast, endlen) == 0) {
			if(b->alines == 0)
				return -2;          /* no body */
			if(r == 1) {
				r = atrail(b);
				if(r < 0)
					return r;
			}
			b->adone = 1;
			break;
		}
		if(r == 2 || b->alast || len == 0 || len % 4 != 0)
			return -2;
		if(len < ALINECOLS || line[len - 1] == '=')
			b->alast = 1;               /* must be the last body line */
		line[len] = '\n';              /* base64decode() wants the newline */
		if(!base64decode(line, (uchar *)buf + out, len + 1, &outlen, 1))
			return -2;
		out += outlen;
		b->alines++;
	}
	return out;
}

ssize
bpeek(Ibuf *b, char *c)
{
	ssize nr;

	if(b->isarmor == UNCHECKED) {
		b->isarmor = isarmor(b);
		if(b->isarmor == -1)
			return -1;
	}
	if(b->eof && b->cur == b->size)
		return 0;
	if(b->cur < b->size) {
		*c = b->buf[b->cur];
		return 1;
	}
	if(b->recording && b->size > 0)
		recappend(b, b->buf, b->size);
	b->cur = b->size = 0;
	if(b->isarmor)
		nr = aread(b, b->buf, IOBUFSIZE);
	else
		nr = ageread(b->fd, b->buf, IOBUFSIZE);
	if(nr == -1)
		return -1;
	if(nr == -2) {
		eset("armor format error");
		return -1;
	}
	if(nr == 0) {
		b->eof = 1;
		return 0;
	}
	b->size = nr;
	*c = b->buf[0];
	return 1;
}

static void
recappend(Ibuf *b, void *buf, usize len)
{
	usize cap, ncap;
	uchar *nbuf;

	if(b->recfail)
		return;
	if(len > 0 && b->rec.capacity == 0) {
		b->rec.buf = malloc(RECINITLEN);
		if(b->rec.buf == NULL) {
			b->recfail = eget();
			return;
		}
		b->rec.capacity = RECINITLEN;
	}
	if(b->rec.len + len > b->rec.capacity) {
		cap = ncap = b->rec.capacity;
		while(b->rec.len + len > ncap) {
			ncap *= 2;
			if(ncap < cap) {
				b->recfail = "allocation length overflow";
				return;
			}
			cap = ncap;
		}
		nbuf = realloc(b->rec.buf, ncap);
		if(nbuf == NULL) {
			b->recfail = eget();
			return;
		}
		b->rec.buf = nbuf;
		b->rec.capacity = ncap;
	}
	memcpy(b->rec.buf + b->rec.len, buf, len);
	b->rec.len += len;
}

uchar *
recstop(Ibuf *b, usize *len)
{
	b->recording = 0;
	if(b->recfail) {
		eset(b->recfail);
		return NULL;
	}
	if(b->rec.capacity == 0) {
		*len = b->cur;
		return b->buf;
	} else {
		recappend(b, b->buf, b->cur);
		*len = b->rec.len;
		return b->rec.buf;
	}
}

ssize
writeall(int fd, const void *buf, usize nbytes)
{
	usize off;
	ssize nw;

	for(off = 0; off < nbytes; off += nw) {
		nw = agewrite(fd, (char *)buf + off, nbytes - off);
		if(nw <= 0)
			return -1;
	}
	return nbytes;
}
