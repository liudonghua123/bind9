/*
 * Copyright (C) Internet Systems Consortium, Inc. ("ISC")
 *
 * SPDX-License-Identifier: MPL-2.0
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, you can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * See the COPYRIGHT file distributed with this work for additional
 * information regarding copyright ownership.
 */

#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>
#if HAVE_SYNC_FILE_RANGE
#include <fcntl.h>
#endif /* HAVE_SYNC_FILE_RANGE */

#include <isc/stdio.h>
#include <isc/util.h>

#include "errno2result.h"

isc_result_t
isc_stdio_open(const char *filename, const char *mode, FILE **fp) {
	FILE *f;

	f = fopen(filename, mode);
	if (f == NULL) {
		return isc__errno2result(errno);
	}

	int r = setvbuf(f, NULL, _IONBF, 0);
	if (r != 0) {
		fclose(f);
		return isc__errno2result(errno);
	}

	*fp = f;
	return ISC_R_SUCCESS;
}

isc_result_t
isc_stdio_close(FILE *f) {
	int r;

	r = fclose(f);
	if (r == 0) {
		return ISC_R_SUCCESS;
	} else {
		return isc__errno2result(errno);
	}
}

isc_result_t
isc_stdio_seek(FILE *f, off_t offset, int whence) {
	int r;

	r = fseeko(f, offset, whence);
	if (r == 0) {
		return ISC_R_SUCCESS;
	} else {
		return isc__errno2result(errno);
	}
}

isc_result_t
isc_stdio_tell(FILE *f, off_t *offsetp) {
	off_t r;

	REQUIRE(offsetp != NULL);

	r = ftello(f);
	if (r >= 0) {
		*offsetp = r;
		return ISC_R_SUCCESS;
	} else {
		return isc__errno2result(errno);
	}
}

isc_result_t
isc_stdio_read(void *ptr, size_t size, size_t nmemb, FILE *f, size_t *nret) {
	isc_result_t result = ISC_R_SUCCESS;
	size_t r;

	clearerr(f);
	r = fread(ptr, size, nmemb, f);
	if (r != nmemb) {
		if (feof(f)) {
			result = ISC_R_EOF;
		} else {
			result = isc__errno2result(errno);
		}
	}
	SET_IF_NOT_NULL(nret, r);
	return result;
}

isc_result_t
isc_stdio_write(const void *ptr, size_t size, size_t nmemb, FILE *f,
		size_t *nret) {
	isc_result_t result = ISC_R_SUCCESS;
	size_t r;

	clearerr(f);
	r = fwrite(ptr, size, nmemb, f);
	if (r != nmemb) {
		result = isc__errno2result(errno);
	}
	SET_IF_NOT_NULL(nret, r);
	return result;
}

isc_result_t
isc_stdio_flush(FILE *f ISC_ATTR_UNUSED) {
	/* We disable buffering when opening the file */
	return ISC_R_SUCCESS;
}

isc_result_t
isc_stdio_sync(FILE *f) {
	struct stat buf;
	int r;

	if (fstat(fileno(f), &buf) != 0) {
		return isc__errno2result(errno);
	}

	/*
	 * Only call fdatasync() on regular files; it fails with EINVAL on
	 * pipes and terminals, which the stream dumpers write to.
	 */
	if ((buf.st_mode & S_IFMT) != S_IFREG) {
		return ISC_R_SUCCESS;
	}

	r = fdatasync(fileno(f));
	if (r == 0) {
		return ISC_R_SUCCESS;
	} else {
		return isc__errno2result(errno);
	}
}

isc_result_t
isc_stdio_sync_range(FILE *f, off_t offset ISC_ATTR_UNUSED,
		     off_t nbytes ISC_ATTR_UNUSED) {
#if HAVE_SYNC_FILE_RANGE
	int r = sync_file_range(fileno(f), offset, nbytes,
				SYNC_FILE_RANGE_WAIT_BEFORE |
					SYNC_FILE_RANGE_WRITE |
					SYNC_FILE_RANGE_WAIT_AFTER);
#else  /* HAVE_SYNC_FILE_RANGE */
	int r = fsync(fileno(f));
#endif /* HAVE_SYNC_FILE_RANGE */
	if (r == 0) {
		return ISC_R_SUCCESS;
	} else {
		return isc__errno2result(errno);
	}
}
