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

#include <inttypes.h>
#include <stdbool.h>

#include <isc/async.h>
#include <isc/atomic.h>
#include <isc/base32.h>
#include <isc/counter.h>
#include <isc/job.h>
#include <isc/log.h>
#include <isc/md.h>
#include <isc/mem.h>
#include <isc/refcount.h>
#include <isc/result.h>
#include <isc/string.h>
#include <isc/tid.h>
#include <isc/util.h>
#include <isc/work.h>

#include <dns/client.h>
#include <dns/db.h>
#include <dns/dnssec.h>
#include <dns/ds.h>
#include <dns/ede.h>
#include <dns/keytable.h>
#include <dns/keyvalues.h>
#include <dns/message.h>
#include <dns/ncache.h>
#include <dns/nsec.h>
#include <dns/nsec3.h>
#include <dns/rdata.h>
#include <dns/rdataset.h>
#include <dns/rdatatype.h>
#include <dns/resolver.h>
#include <dns/validator.h>
#include <dns/view.h>

#include "dns/name.h"

/*! \file
 * \brief
 * Basic processing sequences:
 *
 * \li When called with rdataset and sigrdataset:
 *     validator_start -> validate_answer -> proveunsecure
 *     validator_start -> validate_answer -> validate_nx (if secure wildcard)
 *
 * \li When called with rdataset but no sigrdataset:
 *     validator_start -> proveunsecure
 *
 * \li When called with no rdataset or sigrdataset:
 *     validator_start -> validate_nx -> proveunsecure
 *
 * validator_start:   determine what type of validation to do.
 * validate_answer:   attempt to perform a positive validation.
 * proveunsecure:     attempt to prove the answer comes from an unsecure zone.
 * validate_nx:       attempt to prove a negative response.
 */

#define VALIDATOR_MAGIC	   ISC_MAGIC('V', 'a', 'l', '?')
#define VALID_VALIDATOR(v) ISC_MAGIC_VALID(v, VALIDATOR_MAGIC)

enum valattr {
	VALATTR_CANCELED = 1 << 1,	     /*%< Canceled. */
	VALATTR_TRIEDVERIFY = 1 << 2,	     /*%< We have found a key and have
						attempted a verify. */
	VALATTR_COMPLETE = 1 << 3,	     /*%< Completion event sent. */
	VALATTR_INSECURITY = 1 << 4,	     /*%< Attempting proveunsecure. */
	VALATTR_MAXVALIDATIONS = 1 << 5,     /*%< Max validations quota */
	VALATTR_MAXVALIDATIONFAILS = 1 << 6, /*%< Max validation fails
						quota */

	/*!
	 * NSEC proofs to be looked for.
	 */
	VALATTR_NEEDNOQNAME = 1 << 8,
	VALATTR_NEEDNOWILDCARD = 1 << 9,
	VALATTR_NEEDNODATA = 1 << 10,

	/*!
	 * NSEC proofs that have been found.
	 */
	VALATTR_FOUNDNOQNAME = 1 << 12,
	VALATTR_FOUNDNOWILDCARD = 1 << 13,
	VALATTR_FOUNDNODATA = 1 << 14,
	VALATTR_FOUNDCLOSEST = 1 << 15,
	VALATTR_FOUNDOPTOUT = 1 << 16,
	VALATTR_FOUNDUNKNOWN = 1 << 17,
};

#define NEEDNODATA(val)	     ((val->attributes & VALATTR_NEEDNODATA) != 0)
#define NEEDNOQNAME(val)     ((val->attributes & VALATTR_NEEDNOQNAME) != 0)
#define NEEDNOWILDCARD(val)  ((val->attributes & VALATTR_NEEDNOWILDCARD) != 0)
#define FOUNDNODATA(val)     ((val->attributes & VALATTR_FOUNDNODATA) != 0)
#define FOUNDNOQNAME(val)    ((val->attributes & VALATTR_FOUNDNOQNAME) != 0)
#define FOUNDNOWILDCARD(val) ((val->attributes & VALATTR_FOUNDNOWILDCARD) != 0)
#define FOUNDCLOSEST(val)    ((val->attributes & VALATTR_FOUNDCLOSEST) != 0)
#define FOUNDOPTOUT(val)     ((val->attributes & VALATTR_FOUNDOPTOUT) != 0)

#define CANCELING(v) atomic_load(&(v)->canceling)
#define CANCELED(v)  (((v)->attributes & VALATTR_CANCELED) != 0)
#define COMPLETE(v)  (((v)->attributes & VALATTR_COMPLETE) != 0)

#define NEGATIVE(r) (((r)->attributes.negative))
#define NXDOMAIN(r) (((r)->attributes.nxdomain))

#define MAXVALIDATIONS(r) (((r)->attributes & VALATTR_MAXVALIDATIONS) != 0)
#define MAXVALIDATIONFAILS(r) \
	(((r)->attributes & VALATTR_MAXVALIDATIONFAILS) != 0)

/*
 * How many DS x DNSKEY matching combinations to allow per validation
 * permitted by max-validations-per-fetch; matching a DS against a DNSKEY
 * (a keytag computation) is far cheaper than a signature validation.
 */
#define DS_DNSKEY_COMBINATIONS_PER_VALIDATION 2

static void
destroy_validator(dns_validator_t *val);

static isc_result_t
select_signing_key(dns_validator_t *val, dns_rdataset_t *rdataset);

/*
 * How validate_answer() enters its signature loop: at the first RRSIG, at
 * the current RRSIG with a fetched/validated keyset at hand, or advancing
 * past the current RRSIG after its verification finished.
 */
typedef enum validate_answer_mode {
	VALIDATE_ANSWER_START,
	VALIDATE_ANSWER_RESUME,
	VALIDATE_ANSWER_NEXT,
} validate_answer_mode_t;

static isc_result_t
validate_answer(dns_validator_t *val, validate_answer_mode_t mode);
static isc_result_t
validate_result(dns_validator_t *val, isc_result_t result);
static isc_result_t
validate_work_enqueue(dns_validator_t *val, isc_work_cb cb,
		      isc_work_done_cb done_cb);
static void
validate_work_done(void *arg, isc_result_t result);

static isc_result_t
validate_dnskey(dns_validator_t *val);

static isc_result_t
validate_nx(dns_validator_t *val, bool resume);

static isc_result_t
proveunsecure(dns_validator_t *val, bool have_ds, bool have_dnskey,
	      bool resume);

static void
validator_logv(dns_validator_t *val, isc_logcategory_t category,
	       isc_logmodule_t module, int level, const char *fmt, va_list ap)
	ISC_FORMAT_PRINTF(5, 0);

static void
validator_log(void *val, int level, const char *fmt, ...)
	ISC_FORMAT_PRINTF(3, 4);

static void
validator_logcreate(dns_validator_t *val, dns_name_t *name,
		    dns_rdatatype_t type, const char *caller,
		    const char *operation);

static isc_result_t
create_fetch(dns_validator_t *val, dns_name_t *name, dns_rdatatype_t type,
	     const dns_name_t *domain, dns_delegset_t *delegset,
	     isc_job_cb callback);

static isc_result_t
create_ds_fetch(dns_validator_t *val, dns_linkedname_t *dsname);

static isc_result_t
view_find(dns_validator_t *val, const dns_name_t *name, dns_rdatatype_t type);

/*%
 * Ensure the validator's rdatasets are marked as expired.
 */
static void
expire_rdatasets(dns_validator_t *val) {
	if (dns_rdataset_isassociated(&val->frdataset)) {
		dns_rdataset_expire(&val->frdataset);
	}
	if (dns_rdataset_isassociated(&val->fsigrdataset)) {
		dns_rdataset_expire(&val->fsigrdataset);
	}
}

static void
validate_extendederror(dns_validator_t *val);

static void
validator_addede(dns_validator_t *val, uint16_t code, const char *extra);

/*%
 * Ensure the validator's rdatasets are disassociated.
 */
static void
disassociate_rdatasets(dns_validator_t *val) {
	dns_rdataset_cleanup(&val->fdsset);
	dns_rdataset_cleanup(&val->frdataset);
	dns_rdataset_cleanup(&val->fsigrdataset);
}

/*%
 * Mark the rdatasets in val->vstat with trust level "answer",
 * indicating that they did not validate, but could be cached as insecure.
 */
static isc_result_t
markanswer(dns_validator_t *val, const char *where) {
	validator_log(val, ISC_LOG_DEBUG(3), "marking as answer (%s)", where);
	if (val->rdataset != NULL) {
		dns_rdataset_settrust(val->rdataset, dns_trust_answer);
	}
	if (val->sigrdataset != NULL) {
		dns_rdataset_settrust(val->sigrdataset, dns_trust_answer);
	}

	return ISC_R_SUCCESS;
}

/*%
 * Mark the RRsets in val->vstat with trust level secure.
 */
static void
marksecure(dns_validator_t *val, const char *where) {
	validator_log(val, ISC_LOG_DEBUG(3), "marking as secure (%s)", where);
	dns_rdataset_settrust(val->rdataset, dns_trust_secure);
	if (val->sigrdataset != NULL) {
		dns_rdataset_settrust(val->sigrdataset, dns_trust_secure);
	}
	val->secure = true;
}

/*
 * Finish validator 'val' if we are not waiting for another callback.  Invoke
 * its completion callback with `result` once.
 */
static void
validator_done(void *arg, isc_result_t result) {
	dns_validator_t *val = arg;

	if (result != DNS_R_WAIT && !COMPLETE(val)) {
		val->attributes |= VALATTR_COMPLETE;

		if (result == ISC_R_QUOTA) {
			/*
			 * Log the reason on the validator that actually hit
			 * the quota (it set the attribute); a parent that
			 * merely inherits the quota result from a
			 * sub-validation stays quiet.
			 */
			if (MAXVALIDATIONS(val)) {
				validator_log(val, ISC_LOG_DEBUG(3),
					      "maximum number of validations "
					      "exceeded");
			} else if (MAXVALIDATIONFAILS(val)) {
				validator_log(val, ISC_LOG_DEBUG(3),
					      "maximum number of validation "
					      "failures exceeded");
			}
		}

		if (val->cb_edectx != NULL) {
			dns_ede_copy(val->cb_edectx, &val->edectx);
		}

		val->cb(val, result);
	}
}

static bool
closer_secure_ds_exists(dns_validator_t *val, const dns_name_t *signer,
			const dns_name_t *name) {
	dns_fixedname_t fl;
	dns_name_t *l = dns_fixedname_initname(&fl);
	unsigned int n = dns_name_countlabels(name);
	unsigned int s = dns_name_countlabels(signer);

	for (unsigned int i = s + 1; i < n; i++) {
		isc_result_t result;
		bool secure;

		dns_name_getlabelsequence(name, n - i, i, l);
		result = view_find(val, l, dns_rdatatype_ds);
		secure = (result == ISC_R_SUCCESS &&
			  val->frdataset.trust >= dns_trust_secure);
		disassociate_rdatasets(val);

		if (secure) {
			return true;
		}
	}

	return false;
}

static bool
find_nsec_signer(dns_validator_t *val, dns_rdataset_t *sigp,
		 dns_name_t *signer) {
	dns_rdata_rrsig_t sig;

	if (val->nvalidations != NULL &&
	    dns_rdataset_count(sigp) >= isc_counter_getlimit(val->nvalidations))
	{
		validator_log(val, ISC_LOG_DEBUG(3),
			      "is_insecure_referral: NSEC "
			      "RRSIG too many signatures; refusing "
			      "insecure-delegation proof");
		return false;
	}

	DNS_RDATASET_FOREACH(sigp) {
		dns_rdata_t rdata = DNS_RDATA_INIT;
		dns_rdataset_current(sigp, &rdata);

		isc_result_t result = dns_rdata_tostruct(&rdata, &sig);
		if (result != ISC_R_SUCCESS) {
			validator_log(val, ISC_LOG_DEBUG(3),
				      "is_insecure_referral: NSEC "
				      "RRSIG invalid; refusing "
				      "insecure-delegation proof");
			return false;
		}

		if (dns_name_empty(signer)) {
			dns_name_copy(dns_linkedname_name(&sig.signer), signer);
		} else if (!dns_name_equal(signer,
					   dns_linkedname_name(&sig.signer)))
		{
			validator_log(val, ISC_LOG_DEBUG(3),
				      "is_insecure_referral: NSEC "
				      "RRSIG signers differ; refusing "
				      "insecure-delegation proof");
			return false;
		}
	}

	return !dns_name_empty(signer);
}

/*%
 * The is_insecure_referral() function is called as part of seeking the DS
 * record. Look in the NSEC or NSEC3 record returned from a DS query to see if
 * the record has the NS bitmap set. If so, we are at a delegation point.
 *
 * If the response contains NSEC3 records with too high iterations, we cannot
 * (or rather we are not going to) validate the insecurity proof. Instead we
 * are going to treat the message as insecure and just assume the DS was at
 * the delegation.
 *
 * If 'crossed' is not NULL, it is set to true when a referral is rejected
 * because the NSEC/NSEC3 signer sits above a known secure delegation point.
 * Such a proof is forged: the caller can stop the insecurity walk rather than
 * descend into more attacker-supplied labels.
 *
 * Returns:
 *\li	#true  the NS bitmap was set in the NSEC or NSEC3 record, or
 *	       the NSEC3 covers the name (in case of opt-out), or
 *	       we cannot validate the insecurity proof and are going
 *	       to treat the message as insecure.
 *\li	#false the NS bitmap was not set.
 */
static bool
is_insecure_referral(dns_validator_t *val, dns_name_t *name,
		     dns_rdataset_t *rdataset, isc_result_t dbresult,
		     const char *caller, bool *crossed) {
	dns_fixedname_t fixed;
	dns_label_t hashlabel;
	dns_name_t nsec3name = DNS_NAME_INITEMPTY;
	dns_rdata_nsec3_t nsec3;
	dns_rdataset_t set = DNS_RDATASET_INIT;
	int order;
	int scope;
	bool found = false;
	isc_buffer_t buffer;
	isc_result_t result;
	unsigned char hash[NSEC3_MAX_HASH_LENGTH];
	unsigned char owner[NSEC3_MAX_HASH_LENGTH];
	unsigned int length;
	dns_fixedname_t fsigner;
	dns_name_t *signer = NULL;
	dns_rdataset_t sigset = DNS_RDATASET_INIT;
	const char *ntype = "NSEC";

	switch (dbresult) {
	case DNS_R_NXRRSET:
		dns_rdataset_clone(rdataset, &set);
		break;
	case DNS_R_NCACHENXRRSET:
		result = dns_ncache_getrdataset(rdataset, name,
						dns_rdatatype_nsec, &set);
		if (result == ISC_R_NOTFOUND) {
			goto trynsec3;
		}
		if (result != ISC_R_SUCCESS) {
			return false;
		}
		if (set.trust < dns_trust_secure) {
			dns_rdataset_cleanup(&set);
			goto trynsec3;
		}
		break;
	default:
		UNREACHABLE();
	}

	INSIST(set.type == dns_rdatatype_nsec);

	/*
	 * Is there an NS in the NSEC?
	 */
	result = dns_rdataset_first(&set);
	if (result == ISC_R_SUCCESS) {
		dns_rdata_t rdata = DNS_RDATA_INIT;
		dns_rdataset_current(&set, &rdata);
		found = dns_nsec_typepresent(&rdata, dns_rdatatype_ns);
	}
	dns_rdataset_disassociate(&set);

	/*
	 * Recover the NSEC's RRSIG signer so its authority can be bounded. A
	 * cached proof keeps the signature in the ncache blob; a live NSEC has
	 * it in the parallel signature rdataset.
	 */
	if (found) {
		dns_rdataset_t *sigp = NULL;

		if (dbresult == DNS_R_NCACHENXRRSET) {
			if (dns_ncache_getsigrdataset(rdataset, name,
						      dns_rdatatype_nsec,
						      &sigset) == ISC_R_SUCCESS)
			{
				sigp = &sigset;
			}
		} else if (dns_rdataset_isassociated(&val->fsigrdataset) &&
			   val->fsigrdataset.covers == dns_rdatatype_nsec)
		{
			sigp = &val->fsigrdataset;
		}

		if (sigp != NULL) {
			signer = dns_fixedname_initname(&fsigner);
			if (!find_nsec_signer(val, sigp, signer)) {
				found = false;
				signer = NULL;
				SET_IF_NOT_NULL(crossed, true);
			}
		}
		if (sigp == &sigset) {
			dns_rdataset_cleanup(&sigset);
		}
	}

	goto checksigner;

trynsec3:
	ntype = "NSEC3";
	/*
	 * Iterate over the ncache entry.
	 */
	dns_fixedname_init(&fixed);
	dns_name_downcase(name, dns_name(&fixed));
	name = dns_name(&fixed);
	unsigned int nlabels = dns_name_countlabels(name);

	DNS_RDATASET_FOREACH(rdataset) {
		dns_rdataset_cleanup(&set);
		dns_ncache_current(rdataset, &nsec3name, &set);
		if (set.type != dns_rdatatype_nsec3) {
			continue;
		}
		if (set.trust < dns_trust_secure) {
			continue;
		}

		unsigned int labels = dns_name_countlabels(&nsec3name);
		if (labels < 2 || (labels - 1) > nlabels) {
			/* An NSEC3 owner is a hash label below its zone. */
			continue;
		}

		/*
		 * Only an NSEC3 whose zone encloses the DS name can say
		 * anything about it; dns_nsec3_noexistnodata() applies the
		 * same relevance gate.
		 */
		dns_name_t zone = DNS_NAME_INITEMPTY;
		dns_name_getlabelsequence(&nsec3name, 1, labels - 1, &zone);
		if (!dns_name_issubdomain(name, &zone)) {
			validator_log(val, ISC_LOG_DEBUG(3),
				      "is_insecure_referral: NSEC3 owner zone "
				      "does not enclose the DS name; ignoring");
			signer = NULL;
			continue;
		}

		/*
		 * Remember this NSEC3's zone as the signer to bound. It is
		 * refreshed for every record so that, when one below triggers
		 * the terminal condition, 'signer' reflects that record -- not
		 * some earlier NSEC3. The bound check walks the cache and
		 * would disassociate 'rdataset' (== val->frdataset), which
		 * 'nsec3name' points into, so the zone is copied and the check
		 * runs only after the loop, at checksigner.
		 */
		signer = dns_fixedname_initname(&fsigner);
		dns_name_copy(&zone, signer);

		dns_name_getlabel(&nsec3name, 0, &hashlabel);
		isc_region_consume(&hashlabel, 1);
		isc_buffer_init(&buffer, owner, sizeof(owner));
		result = isc_base32hexnp_decoderegion(&hashlabel, &buffer);
		if (result != ISC_R_SUCCESS) {
			continue;
		}
		DNS_RDATASET_FOREACH(&set) {
			dns_rdata_t rdata = DNS_RDATA_INIT;
			dns_rdataset_current(&set, &rdata);
			(void)dns_rdata_tostruct(&rdata, &nsec3);
			if (nsec3.hash != 1) {
				continue;
			}
			if (nsec3.next.length > NSEC3_MAX_HASH_LENGTH) {
				continue;
			}
			/*
			 * If there are too many iterations assume bad things
			 * are happening and bail out early. Treat as if the
			 * DS was at the delegation.
			 */
			if (nsec3.iterations > DNS_NSEC3_MAXITERATIONS) {
				validator_log(val, ISC_LOG_DEBUG(3),
					      "%s: too many iterations",
					      caller);
				found = true;
				goto checksigner;
			}
			length = isc_iterated_hash(
				hash, nsec3.hash, nsec3.iterations,
				nsec3.salt.base, nsec3.salt.length, name->ndata,
				name->length);
			if (length != isc_buffer_usedlength(&buffer)) {
				continue;
			}
			order = memcmp(hash, owner, length);
			if (order == 0) {
				found = dns_nsec3_typepresent(&rdata,
							      dns_rdatatype_ns);
				goto checksigner;
			}
			if ((nsec3.flags & DNS_NSEC3FLAG_OPTOUT) == 0) {
				continue;
			}
			/*
			 * Does this optout span cover the name?
			 */
			scope = memcmp(owner, nsec3.next.base,
				       nsec3.next.length);
			if ((scope < 0 && order > 0 &&
			     memcmp(hash, nsec3.next.base, length) < 0) ||
			    (scope >= 0 &&
			     (order > 0 ||
			      memcmp(hash, nsec3.next.base, length) < 0)))
			{
				found = true;
				goto checksigner;
			}
		}
	}

checksigner:
	dns_rdataset_cleanup(&set);

	/*
	 * The proof claims an insecure delegation. Reject it if the NSEC/NSEC3
	 * signer sits above a known secure delegation point: such a proof is
	 * forged by a zone above the real zone cut.
	 */
	if (found && signer != NULL &&
	    closer_secure_ds_exists(val, signer, name))
	{
		validator_log(val, ISC_LOG_DEBUG(3),
			      "is_insecure_referral: %s signer above known "
			      "secure DS; refusing insecure-delegation proof",
			      ntype);
		SET_IF_NOT_NULL(crossed, true);
		return false;
	}

	return found;
}

static bool
over_max_fails(dns_validator_t *val);

static void
consume_validation_fail(dns_validator_t *val);

static isc_result_t
select_answer_signing_key(dns_validator_t *val) {
	dns_rdataset_t *rdataset = &val->frdataset;
	isc_result_t result = ISC_R_UNSET;

	if (CANCELED(val) || CANCELING(val)) {
		return ISC_R_CANCELED;
	}

	result = select_signing_key(val, rdataset);
	if (result == ISC_R_SUCCESS) {
		val->keyset = &val->frdataset;
	} else if (result != ISC_R_NOTFOUND) {
		if (over_max_fails(val)) {
			INSIST(val->key == NULL);
			result = ISC_R_QUOTA;
		}
		consume_validation_fail(val);
	}

	return result;
}

/*%
 * We have been asked to look for a key.
 * If found, resume the validation process.
 * If not found, fail the validation process.
 *
 * Runs on the loop: the classification below only consults the view and
 * decides how to continue; any signature verification it leads to is
 * offloaded from validate_answer().
 */
static void
fetch_callback_dnskey(void *arg) {
	dns_fetchresponse_t *resp = (dns_fetchresponse_t *)arg;
	dns_validator_t *val = resp->arg;
	dns_rdataset_t *rdataset = &val->frdataset;
	isc_result_t eresult = resp->result;
	isc_result_t result;

	/* Free resources which are not of interest. */
	if (resp->node != NULL) {
		dns_db_detachnode(&resp->node);
	}
	if (resp->cache != NULL) {
		dns_db_detach(&resp->cache);
	}
	dns_resolver_freefresp(&resp);

	dns_rdataset_cleanup(&val->fsigrdataset);

	dns_resolver_destroyfetch(&val->fetch.handle);

	validator_log(val, ISC_LOG_DEBUG(3), "in fetch_callback_dnskey");

	if (CANCELED(val) || CANCELING(val)) {
		CLEANUP(ISC_R_CANCELED);
	}

	switch (eresult) {
	case ISC_R_CANCELED:
	case ISC_R_SHUTTINGDOWN:
	case ISC_R_QUOTA:
		/* Abort, abort, abort */
		result = eresult;
		break;
	case ISC_R_SUCCESS:
		if ((val->attributes & VALATTR_INSECURITY) != 0) {
			/*
			 * We have a DS (val->dsrdataset) and
			 * DNSKEY (val->fdataset).
			 */
			result = proveunsecure(val, false, true, true);
			break;
		}
		FALLTHROUGH;
	case DNS_R_NCACHENXRRSET:
		if ((val->attributes & VALATTR_INSECURITY) == 0) {
			/*
			 * We have an answer to our DNSKEY query.  Either the
			 * DNSKEY RRset or a NODATA response.
			 */
			validator_log(val, ISC_LOG_DEBUG(3), "%s with trust %s",
				      eresult == ISC_R_SUCCESS
					      ? "keyset"
					      : "NCACHENXRRSET",
				      dns_trust_totext(rdataset->trust));

			result = validate_answer(val, VALIDATE_ANSWER_RESUME);
			break;
		}
		FALLTHROUGH;
	default:
		validator_log(val, ISC_LOG_DEBUG(3),
			      "fetch_callback_dnskey: got %s",
			      isc_result_totext(eresult));
		result = DNS_R_BROKENCHAIN;
		break;
	}

cleanup:
	result = validate_result(val, result);
	validator_done(val, result);
	dns_validator_detach(&val); /* create_fetch */
}

static isc_result_t
create_dnskey_fetch(dns_validator_t *val, dns_name_t *name) {
	return create_fetch(val, name, dns_rdatatype_dnskey, NULL, NULL,
			    fetch_callback_dnskey);
}

/*%
 * We have been asked to look for a DS. This may be part of
 * walking a trust chain, or an insecurity proof.
 *
 * Runs on the loop: the classification below only consults the view and
 * decides how to continue; any signature verification it leads to is
 * offloaded from validate_dnskey() or validate_answer().
 */
static void
fetch_callback_ds(void *arg) {
	dns_fetchresponse_t *resp = (dns_fetchresponse_t *)arg;
	dns_validator_t *val = resp->arg;
	dns_rdataset_t *rdataset = &val->frdataset;
	isc_result_t eresult = resp->result;
	isc_result_t result;
	dns_fixedname_t ffound;
	dns_name_t *foundname = NULL;

	/*
	 * Set 'trustchain' to true if we're walking a chain of
	 * trust; false if we're attempting to prove insecurity.
	 */
	bool trustchain = ((val->attributes & VALATTR_INSECURITY) == 0);

	if (eresult == DNS_R_NXRRSET || eresult == DNS_R_NCACHENXRRSET) {
		/*
		 * Only these results consult the found name (in the
		 * is_insecure_referral() branch below).
		 */
		foundname = dns_fixedname_initname(&ffound);
		dns_name_copy(resp->foundname, foundname);
	}

	/* Free resources which are not of interest. */
	if (resp->node != NULL) {
		dns_db_detachnode(&resp->node);
	}
	if (resp->cache != NULL) {
		dns_db_detach(&resp->cache);
	}
	dns_resolver_freefresp(&resp);

	dns_rdataset_cleanup(&val->fsigrdataset);

	dns_resolver_destroyfetch(&val->fetch.handle);

	validator_log(val, ISC_LOG_DEBUG(3), "in fetch_callback_ds");

	if (CANCELED(val) || CANCELING(val)) {
		CLEANUP(ISC_R_CANCELED);
	}

	if (trustchain) {
		switch (eresult) {
		case ISC_R_SUCCESS:
			/*
			 * We looked for a DS record as part of
			 * following a key chain upwards; resume following
			 * the chain.
			 */
			validator_log(val, ISC_LOG_DEBUG(3),
				      "dsset with trust %s",
				      dns_trust_totext(rdataset->trust));
			val->dsset = &val->frdataset;

			result = validate_dnskey(val);
			break;
		case DNS_R_CNAME:
		case DNS_R_NXRRSET:
		case DNS_R_NCACHENXRRSET:
		case DNS_R_SERVFAIL: /* RFC 1034 parent? */
			/*
			 * Failed to find a DS while following the
			 * chain of trust; now we need to prove insecurity.
			 */
			validator_log(val, ISC_LOG_DEBUG(3),
				      "falling back to insecurity proof (%s)",
				      isc_result_totext(eresult));
			result = proveunsecure(val, false, false, false);
			break;
		case ISC_R_CANCELED:
		case ISC_R_SHUTTINGDOWN:
		case ISC_R_QUOTA:
			/* Abort, abort, abort */
			result = eresult;
			break;
		default:
			validator_log(val, ISC_LOG_DEBUG(3),
				      "fetch_callback_ds: got %s",
				      isc_result_totext(eresult));
			result = DNS_R_BROKENCHAIN;
			break;
		}
	} else {
		switch (eresult) {
		case DNS_R_NXDOMAIN:
		case DNS_R_NCACHENXDOMAIN:
			/*
			 * These results only make sense if we're attempting
			 * an insecurity proof, not when walking a chain of
			 * trust.
			 */

			result = proveunsecure(val, false, false, true);
			break;
		case ISC_R_SUCCESS:
			/*
			 * There is a DS which may or may not be a zone cut.
			 * In either case we are still in a secure zone,
			 * so keep looking for the break in the chain
			 * of trust.
			 */
			result = proveunsecure(val, true, false, true);
			break;
		case DNS_R_NXRRSET:
		case DNS_R_NCACHENXRRSET: {
			bool crossed = false;
			if (is_insecure_referral(val, foundname,
						 &val->frdataset, eresult,
						 "fetch_callback_ds", &crossed))
			{
				/*
				 * Failed to find a DS while trying to prove
				 * insecurity. If this is a zone cut, that
				 * means we're insecure.
				 */
				result = markanswer(val, "fetch_callback_ds");
				break;
			}
			if (crossed) {
				/*
				 * The NSEC/NSEC3 signer sits above a known
				 * secure delegation, so this proof is forged.
				 * Stop instead of descending further.
				 */
				result = DNS_R_NOTINSECURE;
				break;
			}
			result = proveunsecure(val, false, false, true);
			break;
		}
		case DNS_R_CNAME:
			/*
			 * Not a zone cut, so we have to keep looking for
			 * the break point in the chain of trust.
			 */
			result = proveunsecure(val, false, false, true);
			break;
		case ISC_R_CANCELED:
		case ISC_R_SHUTTINGDOWN:
		case ISC_R_QUOTA:
			/* Abort, abort, abort */
			result = eresult;
			break;
		default:
			validator_log(val, ISC_LOG_DEBUG(3),
				      "fetch_callback_ds: got %s",
				      isc_result_totext(eresult));
			result = DNS_R_BROKENCHAIN;
			break;
		}
	}

cleanup:
	result = validate_result(val, result);
	validator_done(val, result);
	dns_validator_detach(&val); /* create_fetch */
}

/*%
 * Common completion for the DNSKEY/DS/CNAME subvalidations, running on the
 * loop: merge the quota attributes, release the subvalidator, and run the
 * continuation 'continue_cb' with the subvalidation result.  Terminal
 * results (canceled, shutting down, quota, broken chain) complete the
 * parent directly and never reach 'continue_cb'.
 */
static void
subvalidator_callback(void *arg, isc_result_t result,
		      isc_result_t (*continue_cb)(dns_validator_t *val,
						  isc_result_t result),
		      const char *caller) {
	dns_validator_t *subvalidator = (dns_validator_t *)arg;
	dns_validator_t *val = MOVE_OWNERSHIP(subvalidator->parent);

	val->subvalidator.handle = NULL;

	if (CANCELED(val) || CANCELING(val)) {
		result = ISC_R_CANCELED;
	}

	validator_log(val, ISC_LOG_DEBUG(3), "in %s", caller);
	if (result != ISC_R_SUCCESS) {
		validator_log(val, ISC_LOG_DEBUG(3), "%s: got %s", caller,
			      isc_result_totext(result));
	}

	switch (result) {
	case ISC_R_SUCCESS:
		break;
	case ISC_R_CANCELED:	 /* Validation was canceled */
	case ISC_R_SHUTTINGDOWN: /* Server shutting down */
	case ISC_R_QUOTA:	 /* Validation fails quota reached */
		val->attributes |= subvalidator->attributes &
				   (VALATTR_MAXVALIDATIONS |
				    VALATTR_MAXVALIDATIONFAILS);
		FALLTHROUGH;
	case DNS_R_BROKENCHAIN:
		dns_validator_shutdown(subvalidator);
		dns_validator_detach(&subvalidator);
		goto cleanup;
	default:
		expire_rdatasets(val);
	}

	dns_validator_shutdown(subvalidator);
	dns_validator_detach(&subvalidator);

	result = continue_cb(val, result);

cleanup:
	validator_done(val, result);
	dns_validator_detach(&val); /* create_validator */
}

static isc_result_t
validator_callback_dnskey_continue(dns_validator_t *val, isc_result_t result) {
	if (result == ISC_R_SUCCESS) {
		validator_log(val, ISC_LOG_DEBUG(3), "keyset with trust %s",
			      dns_trust_totext(val->frdataset.trust));
		result = validate_answer(val, VALIDATE_ANSWER_RESUME);
	} else {
		result = create_dnskey_fetch(val,
					     dns_name(&val->siginfo->signer));
	}

	return validate_result(val, result);
}

/*%
 * Callback from when a DNSKEY RRset has been validated.
 *
 * Resumes the stalled validation process.
 */
static void
validator_callback_dnskey(void *arg, isc_result_t result) {
	subvalidator_callback(arg, result, validator_callback_dnskey_continue,
			      __func__);
}

static isc_result_t
validator_callback_ds_continue(dns_validator_t *val, isc_result_t result) {
	if (result == ISC_R_SUCCESS) {
		bool have_dsset = !NEGATIVE(&val->frdataset) &&
				  val->frdataset.type == dns_rdatatype_ds;
		dns_name_t *name = dns_name(&val->fname);

		validator_log(val, ISC_LOG_DEBUG(3), "%s with trust %s",
			      have_dsset ? "dsset" : "ds non-existence",
			      dns_trust_totext(val->frdataset.trust));

		if ((val->attributes & VALATTR_INSECURITY) != 0) {
			bool crossed = false;
			bool insecure = false;

			if (NEGATIVE(&val->frdataset) &&
			    val->frdataset.type == dns_rdatatype_ds)
			{
				insecure = is_insecure_referral(
					val, name, &val->frdataset,
					DNS_R_NCACHENXRRSET,
					"validator_callback_ds", &crossed);
			}

			if (insecure) {
				result = markanswer(val,
						    "validator_callback_ds");
			} else if (crossed) {
				/*
				 * The NSEC/NSEC3 signer sits above a known
				 * secure delegation, so this proof is forged.
				 * Stop instead of descending further.
				 */
				result = DNS_R_NOTINSECURE;
			} else if (have_dsset) {
				result = proveunsecure(val, true, false, true);
			} else {
				result = proveunsecure(val, false, false, true);
			}
		} else {
			result = validate_dnskey(val);
		}
	} else {
		result = create_ds_fetch(val, val->name);
	}

	return validate_result(val, result);
}

/*%
 * Callback when the DS record has been validated.
 *
 * Resumes validation of the zone key or the unsecure zone proof.
 */
static void
validator_callback_ds(void *arg, isc_result_t result) {
	subvalidator_callback(arg, result, validator_callback_ds_continue,
			      __func__);
}

/*%
 * Callback when the CNAME record has been validated.
 *
 * Resumes validation of the unsecure zone proof.
 */
static isc_result_t
validator_callback_cname_continue(dns_validator_t *val, isc_result_t result) {
	if (result == ISC_R_SUCCESS) {
		validator_log(val, ISC_LOG_DEBUG(3), "cname with trust %s",
			      dns_trust_totext(val->frdataset.trust));
		result = proveunsecure(val, false, false, true);
	} else {
		result = DNS_R_BROKENCHAIN;
	}

	return validate_result(val, result);
}

static void
validator_callback_cname(void *arg, isc_result_t result) {
	dns_validator_t *subvalidator = (dns_validator_t *)arg;

	INSIST((subvalidator->parent->attributes & VALATTR_INSECURITY) != 0);

	subvalidator_callback(arg, result, validator_callback_cname_continue,
			      __func__);
}

/*%
 * Callback for when NSEC records have been validated.
 *
 * Looks for NOQNAME, NODATA and OPTOUT proofs.
 *
 * Resumes the negative response validation by calling validate_nx().
 */
static void
validator_callback_nsec(void *arg, isc_result_t result) {
	dns_validator_t *subvalidator = (dns_validator_t *)arg;
	dns_validator_t *val = MOVE_OWNERSHIP(subvalidator->parent);
	dns_rdataset_t *rdataset = subvalidator->rdataset;
	bool exists, data;

	val->subvalidator.handle = NULL;

	if (CANCELED(val) || CANCELING(val)) {
		result = ISC_R_CANCELED;
	}

	validator_log(val, ISC_LOG_DEBUG(3), "in validator_callback_nsec");
	if (result != ISC_R_SUCCESS) {
		validator_log(val, ISC_LOG_DEBUG(3),
			      "validator_callback_nsec: got %s",
			      isc_result_totext(result));
	}
	switch (result) {
	case ISC_R_SUCCESS: {
		dns_linkedname_t **proofs = val->proofs;
		dns_linkedname_t *proofname = subvalidator->name;
		dns_name_t *wild = dns_name(&val->wild);

		if (rdataset->type == dns_rdatatype_nsec &&
		    rdataset->trust == dns_trust_secure &&
		    (NEEDNODATA(val) || NEEDNOQNAME(val)) &&
		    !FOUNDNODATA(val) && !FOUNDNOQNAME(val) &&
		    dns_name_issubdomain(val->name,
					 &subvalidator->siginfo->signer) &&
		    dns_nsec_noexistnodata(val->type, val->name, proofname,
					   rdataset, &exists, &data, wild,
					   validator_log, val) == ISC_R_SUCCESS)
		{
			if (exists && !data) {
				val->attributes |= VALATTR_FOUNDNODATA;
				if (NEEDNODATA(val)) {
					proofs[DNS_VALIDATOR_NODATAPROOF] =
						proofname;
				}
			}
			if (!exists) {
				dns_name_t *closest = NULL;
				unsigned int clabels;

				val->attributes |= VALATTR_FOUNDNOQNAME;
				if (subvalidator->siginfo != NULL) {
					dns_name_copy(
						&subvalidator->siginfo->signer,
						dns_fixedname_name(
							&val->nseczone));
				}

				closest = dns_name(&val->closest);
				clabels = dns_name_countlabels(closest);
				/*
				 * If we are validating a wildcard response
				 * clabels will not be zero.  We then need
				 * to check if the generated wildcard from
				 * dns_nsec_noexistnodata is consistent with
				 * the wildcard used to generate the response.
				 */
				if (clabels == 0 ||
				    dns_name_countlabels(wild) == clabels + 1)
				{
					val->attributes |= VALATTR_FOUNDCLOSEST;
				}
				/*
				 * The NSEC noqname proof also contains
				 * the closest encloser.
				 */
				if (NEEDNOQNAME(val)) {
					proofs[DNS_VALIDATOR_NOQNAMEPROOF] =
						proofname;
					val->noqnametype = dns_rdatatype_nsec;
				}
			}
		}
		break;
	}
	case ISC_R_CANCELED:	 /* Validation was canceled */
	case ISC_R_SHUTTINGDOWN: /* Server shutting down */
	case ISC_R_QUOTA:	 /* Validation fails quota reached */
		val->attributes |= subvalidator->attributes &
				   (VALATTR_MAXVALIDATIONS |
				    VALATTR_MAXVALIDATIONFAILS);
		break;
	case DNS_R_BROKENCHAIN:
		val->authfail++;
		FALLTHROUGH;
	default:
		if (val->nxset != NULL) {
			val->nxset->attributes.ncache = false;
		}
		break;
	}

	dns_validator_shutdown(subvalidator);
	dns_validator_detach(&subvalidator);

	switch (result) {
	case ISC_R_CANCELED:	 /* Validation was canceled */
	case ISC_R_SHUTTINGDOWN: /* Server shutting down */
	case ISC_R_QUOTA:	 /* Validation fails quota reached */
		break;
	default:
		result = validate_nx(val, true);
	}

	result = validate_result(val, result);

	validator_done(val, result);
	dns_validator_detach(&val); /* create_validator */
}

/*%
 * Looks for the requested name and type in the view (zones and cache).
 *
 * Returns:
 * \li	ISC_R_SUCCESS
 * \li	ISC_R_NOTFOUND
 * \li	DNS_R_NCACHENXDOMAIN
 * \li	DNS_R_NCACHENXRRSET
 * \li	DNS_R_NXRRSET
 * \li	DNS_R_NXDOMAIN
 * \li	DNS_R_BROKENCHAIN
 */
static isc_result_t
view_find(dns_validator_t *val, const dns_name_t *name,
	  const dns_rdatatype_t type) {
	dns_fixedname_t fixedname;
	dns_name_t *foundname;
	isc_result_t result;
	unsigned int options;

	disassociate_rdatasets(val);

	options = DNS_DBFIND_PENDINGOK;
	foundname = dns_fixedname_initname(&fixedname);
	result = dns_view_find(val->view, name, type, 0, options, false, NULL,
			       foundname, &val->frdataset, &val->fsigrdataset);

	if (result == DNS_R_NXDOMAIN) {
		goto notfound;
	} else if (result != ISC_R_SUCCESS && result != DNS_R_NCACHENXDOMAIN &&
		   result != DNS_R_NCACHENXRRSET && result != DNS_R_EMPTYNAME &&
		   result != DNS_R_NXRRSET && result != ISC_R_NOTFOUND)
	{
		result = ISC_R_NOTFOUND;
		goto notfound;
	}

	return result;

notfound:
	disassociate_rdatasets(val);

	return result;
}

/*%
 * Reject validation of the same (name, type) as an ancestor.
 *
 * DS at a CNAME owner may be needed to prove insecurity. Fetch loops are
 * checked by dns_resolver_createfetch().
 */
static bool
check_deadlock(dns_validator_t *val, dns_name_t *name, dns_rdatatype_t type,
	       dns_rdataset_t *rdataset, dns_rdataset_t *sigrdataset) {
	for (dns_validator_t *cur = val; cur != NULL; cur = cur->parent) {
		if (!dns_name_equal(cur->name, name)) {
			continue;
		}

		/*
		 * Not a loop: NSEC3 is meta data, so proving a name's
		 * nonexistence can need the NSEC3 RRset that proves it
		 * validated at its own owner name.  Allow that when we hold a
		 * concrete RRset and the ancestor runs a message-driven
		 * nonexistence proof.
		 */
		if (cur->type == dns_rdatatype_nsec3 && rdataset != NULL &&
		    sigrdataset != NULL && cur->message != NULL &&
		    cur->rdataset == NULL && cur->sigrdataset == NULL)
		{
			continue;
		}

		/*
		 * An ancestor at this name is already validating this type; a
		 * shared fetch would block on itself.
		 */
		if (cur->type == type) {
			validator_log(val, ISC_LOG_DEBUG(3),
				      "continuing validation would lead to "
				      "deadlock: aborting validation");
			return true;
		}
	}
	return false;
}

/*%
 * Start a fetch for the requested name and type.  When 'domain' and
 * 'delegset' are non-NULL, they are passed as a delegation hint to the
 * resolver, which will use them directly instead of looking up the
 * closest known zone cut.
 */
static isc_result_t
create_fetch(dns_validator_t *val, dns_name_t *name, dns_rdatatype_t type,
	     const dns_name_t *domain, dns_delegset_t *delegset,
	     isc_job_cb callback) {
	unsigned int fopts = 0;
	isc_result_t result;

	disassociate_rdatasets(val);

	if (check_deadlock(val, name, type, NULL, NULL)) {
		return ISC_R_DEADLOCK;
	}

	if ((val->options & DNS_VALIDATOR_NOCDFLAG) != 0) {
		fopts |= DNS_FETCHOPT_NOCDFLAG;
	}

	if ((val->options & DNS_VALIDATOR_NONTA) != 0) {
		fopts |= DNS_FETCHOPT_NONTA;
	}

	validator_logcreate(val, name, type, __func__, "fetch");

	dns_validator_ref(val);
	result = dns_resolver_createfetch(
		val->view->resolver, name, type, domain, delegset, NULL, NULL,
		0, fopts, 0, val->qc, val->gqc, val->parent_fetch, val->loop,
		callback, val, &val->edectx, &val->frdataset,
		&val->fsigrdataset, &val->fetch.handle);
	if (result == DNS_R_LOOPDETECTED) {
		validator_log(val, ISC_LOG_DEBUG(3),
			      "fetch would join a fetch waiting on this "
			      "validation: aborting validation");
	}
	if (result != ISC_R_SUCCESS) {
		dns_validator_detach(&val);
		return result;
	}

	return DNS_R_WAIT;
}

/*%
 * Fetch DS from the parent, using a cached delegation hint if available.
 */
static isc_result_t
create_ds_fetch(dns_validator_t *val, dns_linkedname_t *name) {
	isc_result_t result;
	dns_fixedname_t pfixed, fixed;
	dns_name_t *pname = NULL, *fname = NULL;
	dns_delegset_t *delegset = NULL;
	const dns_name_t *parent = NULL;
	unsigned int n;

	n = dns_name_countlabels(dns_name(name));
	if (n > 1) {
		pname = dns_fixedname_initname(&pfixed);
		dns_name_getlabelsequence(dns_linkedname_name(name), 1, n - 1,
					  pname);

		fname = dns_fixedname_initname(&fixed);
		result = dns_view_bestzonecut(val->view, pname, fname, NULL, 0,
					      0, true, true, &delegset);
		if (result == ISC_R_SUCCESS && delegset != NULL) {
			parent = fname;
		} else if (delegset != NULL) {
			dns_delegset_detach(&delegset);
		}
	}

	result = create_fetch(val, dns_name(name), dns_rdatatype_ds, parent,
			      delegset, fetch_callback_ds);
	if (delegset != NULL) {
		dns_delegset_detach(&delegset);
	}

	return result;
}

/*%
 * Start a subvalidation process.
 */
static isc_result_t
create_validator(dns_validator_t *val, dns_linkedname_t *name,
		 dns_rdatatype_t type, dns_rdataset_t *rdataset,
		 dns_rdataset_t *sigrdataset, isc_work_done_cb cb) {
	isc_result_t result;
	unsigned int vopts = DNS_VALIDATOR_DEFER;
	dns_rdataset_t *sig = NULL;

	if (sigrdataset != NULL && dns_rdataset_isassociated(sigrdataset)) {
		sig = sigrdataset;
	}

	if (check_deadlock(val, dns_name(name), type, rdataset, sig)) {
		validator_log(val, ISC_LOG_DEBUG(3),
			      "deadlock found (create_validator)");
		return ISC_R_DEADLOCK;
	}

	/* OK to clear other options, but preserve NOCDFLAG and NONTA. */
	vopts |= (val->options &
		  (DNS_VALIDATOR_NOCDFLAG | DNS_VALIDATOR_NONTA));

	validator_logcreate(val, dns_name(name), type, __func__, "validator");

	dns_validator_ref(val);
	result = dns_validator_create(
		val->view, name, type, rdataset, sig, NULL, vopts, val->loop,
		cb, val, val->nvalidations, val->nfails, val->qc, val->gqc,
		val->parent_fetch, &val->edectx, &val->subvalidator.handle);
	if (result != ISC_R_SUCCESS) {
		dns_validator_detach(&val);
		return result;
	}

	val->subvalidator.handle->parent = val;
	val->subvalidator.handle->depth = val->depth + 1;

	dns_validator_send(val->subvalidator.handle);

	return DNS_R_WAIT;
}

/*%
 * Try to find a key that could have signed val->siginfo among those in
 * 'rdataset'.  If found, build a dst_key_t for it and point val->key at
 * it.
 *
 * If val->key is already non-NULL, locate it in the rdataset and then
 * search past it for the *next* key that could have signed 'siginfo', then
 * set val->key to that.
 *
 * Returns ISC_R_SUCCESS if a possible matching key has been found,
 * ISC_R_NOTFOUND if not. Any other value indicates error.
 */
static isc_result_t
select_signing_key(dns_validator_t *val, dns_rdataset_t *rdataset) {
	isc_result_t result;

	if (val->key == NULL) {
		result = dns_rdataset_first(rdataset);
	} else {
		dst_key_free(&val->key);
		val->key = NULL;
		result = dns_rdataset_next(rdataset);
	}

	for (; result == ISC_R_SUCCESS; result = dns_rdataset_next(rdataset)) {
		dns_rdata_rrsig_t *siginfo = val->siginfo;
		dns_rdata_t rdata = DNS_RDATA_INIT;
		dns_rdata_dnskey_t key;
		isc_region_t r;

		dns_rdataset_current(rdataset, &rdata);
		dns_rdata_tostruct(&rdata, &key); /* can't fail */

		if (key.algorithm != siginfo->algorithm ||
		    (key.flags & DNS_KEYFLAG_REVOKE) != 0 ||
		    !dns_dnssec_iszonekey(&key))
		{
			continue;
		}

		dns_rdata_toregion(&rdata, &r);
		if (dst_region_computeid(&r) != siginfo->keyid) {
			continue;
		}

		result = dns_dnssec_keyfromrdata(dns_name(&siginfo->signer),
						 &rdata, val->view->mctx,
						 &val->key);
		/* Don't count unsupported algorithm towards max fails */
		if (result == DST_R_UNSUPPORTEDALG) {
			/* Continue with the next key */
			continue;
		}
		if (result != ISC_R_SUCCESS) {
			validator_log(val, ISC_LOG_DEBUG(3),
				      "failed to load DNSKEY (keyid=%u): %s",
				      siginfo->keyid,
				      isc_result_totext(result));
		}
		return result;
	}

	return ISC_R_NOTFOUND;
}

/*%
 * Get the key that generated the signature in val->siginfo.
 */
static isc_result_t
seek_dnskey(dns_validator_t *val) {
	isc_result_t result;
	dns_rdata_rrsig_t *siginfo = val->siginfo;
	unsigned int nlabels;
	int order;
	dns_namereln_t namereln;

	/*
	 * Is the signer name appropriate for this signature?
	 *
	 * The signer name must be at the same level as the owner name
	 * or closer to the DNS root.
	 */
	namereln = dns_name_fullcompare(val->name, &siginfo->signer, &order,
					&nlabels);
	if (namereln != dns_namereln_subdomain &&
	    namereln != dns_namereln_equal)
	{
		return DNS_R_CONTINUE;
	}

	if (namereln == dns_namereln_equal) {
		/*
		 * If this is a self-signed keyset, it must not be a zone key
		 * (since seek_dnskey is not called from validate_dnskey).
		 */
		if (val->rdataset->type == dns_rdatatype_dnskey) {
			return DNS_R_CONTINUE;
		}

		/*
		 * Records appearing in the parent zone at delegation
		 * points cannot be self-signed.
		 */
		if (dns_rdatatype_atparent(val->rdataset->type)) {
			return DNS_R_CONTINUE;
		}
	} else {
		/*
		 * SOA and NS RRsets can only be signed by a key with
		 * the same name.
		 */
		if (val->rdataset->type == dns_rdatatype_soa ||
		    val->rdataset->type == dns_rdatatype_ns)
		{
			const char *type;

			if (val->rdataset->type == dns_rdatatype_soa) {
				type = "SOA";
			} else {
				type = "NS";
			}
			validator_log(val, ISC_LOG_DEBUG(3),
				      "%s signer mismatch", type);
			return DNS_R_CONTINUE;
		}
	}

	/*
	 * Do we know about this key?
	 */
	result = view_find(val, dns_name(&siginfo->signer),
			   dns_rdatatype_dnskey);
	switch (result) {
	case ISC_R_SUCCESS:
		/*
		 * We have an rrset for the given keyname.
		 */
		val->keyset = &val->frdataset;
		if (val->keyset->trust >= dns_trust_secure) {
			/*
			 * The caller offloads the key selection and the
			 * verification to a worker.
			 */
			validator_log(val, ISC_LOG_DEBUG(3),
				      "keyset with trust %s",
				      dns_trust_totext(val->keyset->trust));

			result = ISC_R_SUCCESS;
		} else if (DNS_TRUST_PENDING(val->keyset->trust) ||
			   DNS_TRUST_ANSWER(val->keyset->trust))
		{
			/*
			 * We know the key but haven't validated it yet, or
			 * we had a key with trust level "answer" and
			 * a DS record for the zone has now been added.
			 */
			return create_validator(
				val, &val->siginfo->signer,
				dns_rdatatype_dnskey, &val->frdataset,
				&val->fsigrdataset, validator_callback_dnskey);
		} else {
			/*
			 * The key is legitimately insecure.  There's no
			 * point in even attempting verification.
			 */
			val->key = NULL;
			result = ISC_R_SUCCESS;
		}
		break;

	case ISC_R_NOTFOUND:
		/*
		 * We don't know anything about this key.
		 */
		return create_dnskey_fetch(val, dns_name(&siginfo->signer));

	case DNS_R_NCACHENXDOMAIN:
	case DNS_R_NCACHENXRRSET:
	case DNS_R_EMPTYNAME:
	case DNS_R_NXDOMAIN:
	case DNS_R_NXRRSET:
		/*
		 * This key doesn't exist.
		 */
		result = DNS_R_CONTINUE;
		break;

	case DNS_R_BROKENCHAIN:
		return result;

	default:
		break;
	}

	if (val->keyset != &val->frdataset) {
		dns_rdataset_cleanup(&val->frdataset);
	}
	dns_rdataset_cleanup(&val->fsigrdataset);

	return result;
}

/*
 * Compute the tag for a key represented in a DNSKEY rdata.
 */
static dns_keytag_t
compute_keytag(dns_rdata_t *rdata) {
	isc_region_t r;

	dns_rdata_toregion(rdata, &r);
	return dst_region_computeid(&r);
}

static bool
over_max_validations(dns_validator_t *val) {
	if (val->nvalidations == NULL ||
	    isc_counter_used(val->nvalidations) <
		    isc_counter_getlimit(val->nvalidations))
	{
		return false;
	}

	/* The attribute is set only on failure */
	val->attributes |= VALATTR_MAXVALIDATIONS;
	return true;
}

static void
consume_validation(dns_validator_t *val) {
	if (val->nvalidations == NULL) {
		return;
	}
	(void)isc_counter_increment(val->nvalidations);
}

static bool
over_max_fails(dns_validator_t *val) {
	if (val->nfails == NULL ||
	    isc_counter_used(val->nfails) < isc_counter_getlimit(val->nfails))
	{
		return false;
	}

	/* The attribute is set only on failure */
	val->attributes |= VALATTR_MAXVALIDATIONFAILS;
	return true;
}

static void
consume_validation_fail(dns_validator_t *val) {
	if (val->nfails == NULL) {
		return;
	}
	(void)isc_counter_increment(val->nfails);
}

/*%
 * Is the DNSKEY rrset in val->rdataset self-signed?
 */
static isc_result_t
selfsigned_dnskey(dns_validator_t *val) {
	dns_rdataset_t *rdataset = val->rdataset;
	dns_rdataset_t *sigrdataset = val->sigrdataset;
	dns_name_t *name = dns_name(val->name);
	isc_result_t result;
	isc_mem_t *mctx = val->view->mctx;
	bool match = false;

	if (rdataset->type != dns_rdatatype_dnskey) {
		return DNS_R_NOKEYMATCH;
	}

	DNS_RDATASET_FOREACH(rdataset) {
		dns_rdata_t keyrdata = DNS_RDATA_INIT;
		dns_rdata_dnskey_t key;
		dns_rdata_rrsig_t sig;
		dns_keytag_t keytag;

		dns_rdataset_current(rdataset, &keyrdata);
		result = dns_rdata_tostruct(&keyrdata, &key);
		RUNTIME_CHECK(result == ISC_R_SUCCESS);
		keytag = compute_keytag(&keyrdata);

		DNS_RDATASET_FOREACH(sigrdataset) {
			dns_rdata_t sigrdata = DNS_RDATA_INIT;
			dst_key_t *dstkey = NULL;

			dns_rdataset_current(sigrdataset, &sigrdata);
			result = dns_rdata_tostruct(&sigrdata, &sig);
			RUNTIME_CHECK(result == ISC_R_SUCCESS);

			if (sig.algorithm != key.algorithm ||
			    sig.keyid != keytag ||
			    !dns_name_equal(name, &sig.signer))
			{
				continue;
			}

			/*
			 * If the REVOKE bit is not set we have a
			 * theoretically self-signed DNSKEY RRset;
			 * this will be verified later.
			 *
			 * We don't return the answer yet, though,
			 * because we need to check the remaining keys
			 * and possbly remove them if they're revoked.
			 */
			if ((key.flags & DNS_KEYFLAG_REVOKE) == 0) {
				match = true;
				break;
			}

			/*
			 * If this RRset is pending and it is trusted,
			 * see if it was self signed by this DNSKEY.
			 */
			if (DNS_TRUST_PENDING(rdataset->trust) &&
			    dns_view_istrusted(val->view, name, &key))
			{
				result = dns_dnssec_keyfromrdata(
					name, &keyrdata, mctx, &dstkey);
				if (result == DST_R_UNSUPPORTEDALG) {
					/* don't count towards max fails */
					break; /* continue with next key */
				} else if (result != ISC_R_SUCCESS) {
					consume_validation(val);
					if (over_max_fails(val)) {
						return ISC_R_QUOTA;
					}
					consume_validation_fail(val);
					break; /* continue with next key */
				}

				if (over_max_validations(val)) {
					dst_key_free(&dstkey);
					return ISC_R_QUOTA;
				}
				consume_validation(val);

				result = dns_dnssec_verify(
					name, rdataset, dstkey, true, mctx,
					&sigrdata, NULL, NULL);
				switch (result) {
				case DNS_R_SIGFUTURE:
				case DNS_R_SIGEXPIRED:
					/*
					 * Temporal errors don't count towards
					 * max fails.
					 */
					break;
				case ISC_R_SUCCESS:
					/*
					 * The key with the REVOKE flag has
					 * self signed the RRset so it is no
					 * good.
					 */
					dns_view_untrust(val->view, name, &key);
					break;
				default:
					if (over_max_fails(val)) {
						dst_key_free(&dstkey);
						return ISC_R_QUOTA;
					}
					consume_validation_fail(val);
					break;
				}

				dst_key_free(&dstkey);
			} else if (rdataset->trust >= dns_trust_secure) {
				/*
				 * We trust this RRset so if the key is
				 * marked revoked remove it.
				 */
				dns_view_untrust(val->view, name, &key);
			}
		}
	}

	if (!match) {
		return DNS_R_NOKEYMATCH;
	}

	return ISC_R_SUCCESS;
}

/*%
 * Attempt to verify the rdataset using the given key and rdata (RRSIG).
 * The signature was good and from a wildcard record and the QNAME does
 * not match the wildcard we need to look for a NOQNAME proof.
 *
 * Returns:
 * \li	ISC_R_SUCCESS if the verification succeeds.
 * \li	Others if the verification fails.
 */
static isc_result_t
verify(dns_validator_t *val, dst_key_t *key, dns_rdata_t *rdata,
       uint16_t keyid) {
	isc_result_t result;
	dns_fixedname_t fwild, fsigner;
	bool ignore = false;
	dns_name_t *wild = dns_fixedname_initname(&fwild);
	dns_name_t *wildsigner = dns_fixedname_initname(&fsigner);

	if (DNS_TRUST_SECURE(val->rdataset->trust)) {
		/*
		 * This RRset was already verified before.
		 */
		return ISC_R_SUCCESS;
	}

	val->attributes |= VALATTR_TRIEDVERIFY;
	if (over_max_validations(val)) {
		return ISC_R_QUOTA;
	}
	consume_validation(val);

again:
	result = dns_dnssec_verify(dns_name(val->name), val->rdataset, key,
				   ignore, val->view->mctx, rdata, wild,
				   wildsigner);
	if ((result == DNS_R_SIGEXPIRED || result == DNS_R_SIGFUTURE) &&
	    val->view->acceptexpired)
	{
		ignore = true;
		goto again;
	}

	if (ignore && (result == ISC_R_SUCCESS || result == DNS_R_FROMWILDCARD))
	{
		validator_log(val, ISC_LOG_INFO,
			      "accepted expired %sRRSIG (keyid=%u)",
			      (result == DNS_R_FROMWILDCARD) ? "wildcard " : "",
			      keyid);
	} else if (result == DNS_R_SIGEXPIRED || result == DNS_R_SIGFUTURE) {
		validator_log(val, ISC_LOG_INFO,
			      "verify failed due to bad signature (keyid=%u): "
			      "%s",
			      keyid, isc_result_totext(result));
	} else {
		validator_log(val, ISC_LOG_DEBUG(3),
			      "verify rdataset (keyid=%u): %s", keyid,
			      isc_result_totext(result));
	}
	if (result == DNS_R_FROMWILDCARD) {
		if (!dns_name_equal(val->name, wild)) {
			dns_name_t *closest = dns_name(&val->closest);

			/*
			 * Compute the closest encloser in case we need it
			 * for the NSEC3 NOQNAME proof.
			 */
			dns_name_copy(wild, closest);
			dns_name_getlabelsequence(
				closest, 1, dns_name_countlabels(closest) - 1,
				closest);
			dns_name_copy(wildsigner, dns_name(&val->wildsigner));
			val->attributes |= VALATTR_NEEDNOQNAME;
		}
		result = ISC_R_SUCCESS;
	}

	switch (result) {
	case DNS_R_SIGFUTURE:
	case DNS_R_SIGEXPIRED:
		/*
		 * Temporal errors don't count towards max fails.
		 */
		validator_addede(val,
				 result == DNS_R_SIGEXPIRED
					 ? DNS_EDE_SIGNATUREEXPIRED
					 : DNS_EDE_SIGNATURENOTYETVALID,
				 NULL);
		break;
	case ISC_R_SUCCESS:
		break;
	default:
		if (over_max_fails(val)) {
			result = ISC_R_QUOTA;
			break;
		}
		consume_validation_fail(val);
		break;
	}
	return result;
}

/*%
 * Attempts positive response validation of a normal RRset.
 *
 * Returns:
 * \li	ISC_R_SUCCESS	Validation completed successfully
 * \li	DNS_R_WAIT	Validation has started but is waiting
 *			for an event.
 * \li	Other return codes are possible and all indicate failure.
 */

static void
validator_cancel_finish(dns_validator_t *validator);

/*%
 * Select a signing key for the current RRSIG (unless one is already at
 * hand) and attempt verification, retrying with every further candidate
 * key in the keyset.
 *
 * Runs on a worker thread: everything here operates on validator-owned
 * memory only (the keyset rdataset, the current RRSIG rdata and the
 * validation counters).  It must not consult the view, the cache or the
 * key table -- their locks are contended by the query path on the loops.
 */
static isc_result_t
validate_signing_work(void *arg) {
	dns_validator_t *val = arg;
	isc_result_t result;

	if (CANCELED(val) || CANCELING(val)) {
		return ISC_R_CANCELED;
	}

	if (val->key == NULL) {
		result = select_answer_signing_key(val);
		switch (result) {
		case ISC_R_CANCELED:	 /* Validation was canceled */
		case ISC_R_SHUTTINGDOWN: /* Server shutting down */
		case ISC_R_QUOTA:	 /* Validation fails quota reached */
			return result;
		case ISC_R_SUCCESS:
			break;
		case ISC_R_NOTFOUND:
			/* No key matches this signature; try the next one. */
			return DNS_R_CONTINUE;
		default:
			/*
			 * A real key-load error, not just "no matching key":
			 * deliver it as the failure result if no other
			 * signature validates.
			 */
			val->answer_result = result;
			return DNS_R_CONTINUE;
		}
	}

	do {
		if (CANCELED(val) || CANCELING(val)) {
			result = ISC_R_CANCELED;
		} else {
			result = verify(val, val->key, &val->rdata,
					val->siginfo->keyid);
		}
		val->answer_result = result;

		switch (result) {
		case ISC_R_CANCELED:	 /* Validation was canceled */
		case ISC_R_SHUTTINGDOWN: /* Server shutting down */
		case ISC_R_QUOTA:	 /* Validation fails quota reached */
		case ISC_R_SUCCESS:	 /* We found a valid signature. */
			if (val->key != NULL) {
				dst_key_free(&val->key);
				val->key = NULL;
			}
			break;
		default:
			/* Select next signing key. */
			result = select_signing_key(val, val->keyset);
			if (result == ISC_R_SUCCESS) {
				INSIST(val->key != NULL);
			} else if (result == ISC_R_NOTFOUND) {
				INSIST(val->key == NULL);
			} else {
				if (over_max_fails(val)) {
					INSIST(val->key == NULL);
					result = ISC_R_QUOTA;
				}
				val->answer_result = result;
				consume_validation_fail(val);
			}
			break;
		}
	} while (val->key != NULL);
	result = val->answer_result;

	if (CANCELING(val)) {
		result = ISC_R_CANCELED;
	}

	return result;
}

/*%
 * A verification work item for the current RRSIG has finished; decide, on
 * the loop, how the answer validation proceeds.
 */
static void
validate_answer_signing_done(void *arg, isc_result_t result) {
	dns_validator_t *val = arg;

	if (result == ISC_R_SUCCESS) {
		dns_rdataset_trimttl(val->rdataset, val->sigrdataset,
				     val->siginfo, val->start,
				     val->view->acceptexpired);
	}

	if (val->key != NULL) {
		dst_key_free(&val->key);
		val->key = NULL;
	}
	if (val->keyset != NULL) {
		dns_rdataset_disassociate(val->keyset);
		val->keyset = NULL;
	}

	switch (result) {
	case ISC_R_CANCELED:
		validator_log(val, ISC_LOG_DEBUG(3), "validation was canceled");
		goto done;
	case ISC_R_SHUTTINGDOWN:
		validator_log(val, ISC_LOG_DEBUG(3), "server is shutting down");
		goto done;
	case ISC_R_QUOTA:
		/* validator_done() logs the specific quota reason. */
		goto done;
	default:
		break;
	}

	if (NEEDNOQNAME(val)) {
		if (val->message == NULL) {
			validator_log(val, ISC_LOG_DEBUG(3),
				      "no message available for noqname proof");
			result = DNS_R_NOVALIDSIG;
			goto done;
		}

		validator_log(val, ISC_LOG_DEBUG(3),
			      "looking for noqname proof");
		result = validate_nx(val, false);
		goto done;
	}

	if (result == ISC_R_SUCCESS) {
		marksecure(val, "noqname proof not needed");
		goto done;
	}

	if (result != DNS_R_CONTINUE) {
		validator_log(val, ISC_LOG_DEBUG(3), "verify failure: %s",
			      isc_result_totext(result));
	}

	/* This signature did not verify; move on to the next RRSIG. */
	result = validate_answer(val, VALIDATE_ANSWER_NEXT);

done:
	result = validate_result(val, result);
	validator_done(val, result);
}

static isc_result_t
validate_answer(dns_validator_t *val, validate_answer_mode_t mode) {
	isc_result_t result = ISC_R_SUCCESS;
	bool resume = (mode == VALIDATE_ANSWER_RESUME);

	/*
	 * Caller must be holding the validator lock.
	 */

	if (CANCELING(val)) {
		result = ISC_R_CANCELED;
		goto cleanup;
	}

	switch (mode) {
	case VALIDATE_ANSWER_START:
		val->answer_result = DNS_R_NOVALIDSIG;
		result = dns_rdataset_first(val->sigrdataset);
		break;
	case VALIDATE_ANSWER_RESUME:
		/* We already have a sigrdataset. */
		validator_log(val, ISC_LOG_DEBUG(3), "resuming validate");
		result = ISC_R_SUCCESS;
		break;
	case VALIDATE_ANSWER_NEXT:
		result = dns_rdataset_next(val->sigrdataset);
		break;
	}

	if (result != ISC_R_SUCCESS) {
		goto cleanup;
	}

	if (mode != VALIDATE_ANSWER_NEXT) {
		val->unsupported_algorithm = 0;
		val->unsupported_digest = 0;
	}

	while (result == ISC_R_SUCCESS) {
		dns_rdata_reset(&val->rdata);

		dns_rdataset_current(val->sigrdataset, &val->rdata);
		if (val->siginfo == NULL) {
			val->siginfo = isc_mem_get(val->view->mctx,
						   sizeof(*val->siginfo));
		}
		result = dns_rdata_tostruct(&val->rdata, val->siginfo);
		if (result != ISC_R_SUCCESS) {
			return result;
		}

		/*
		 * At this point we could check that the signature algorithm
		 * was known and "sufficiently good".
		 */
		if (!dns_resolver_algorithm_supported(
			    val->view->resolver,
			    dns_name(&val->siginfo->signer),
			    val->siginfo->algorithm, val->siginfo->signature,
			    val->siginfo->siglen))
		{
			if (val->unsupported_algorithm == 0) {
				val->unsupported_algorithm =
					val->siginfo->algorithm;
				/*
				 * XXXMPA save PRIVATEOID/PRIVATEDNS identifier
				 * here
				 */
			}
			goto next_signature;
		}

		if (resume) {
			/*
			 * The DNSKEY query or subvalidation left its answer
			 * in val->frdataset; only a secure DNSKEY RRset can
			 * verify anything.
			 */
			if (dns_rdataset_isassociated(&val->frdataset) &&
			    val->frdataset.type == dns_rdatatype_dnskey &&
			    val->frdataset.trust >= dns_trust_secure)
			{
				val->keyset = &val->frdataset;
			} else {
				goto next_signature;
			}
		} else {
			result = seek_dnskey(val);
			switch (result) {
			case ISC_R_SUCCESS:
				break;
			case DNS_R_CONTINUE:
				goto next_signature;
			case DNS_R_WAIT:
			default:
				return result;
			}

			/*
			 * There isn't a secure DNSKEY for this signature so
			 * move onto the next RRSIG.
			 */
			if (val->keyset == NULL ||
			    !dns_rdataset_isassociated(val->keyset) ||
			    val->keyset->trust < dns_trust_secure)
			{
				goto next_signature;
			}
		}

		/*
		 * Offload the key selection and the signature verification;
		 * validate_answer_signing_done() carries on from there.
		 */
		INSIST(val->key == NULL);
		return validate_work_enqueue(val, validate_signing_work,
					     validate_answer_signing_done);

	next_signature:
		resume = false;
		result = dns_rdataset_next(val->sigrdataset);
	}

cleanup:
	/* Only signature-iteration results reach this point. */
	if (result != ISC_R_NOMORE) {
		validator_log(val, ISC_LOG_DEBUG(3),
			      "failed to iterate signatures: %s",
			      isc_result_totext(result));
		return result;
	}

	validate_extendederror(val);

	validator_log(val, ISC_LOG_INFO, "no valid signature found");
	return val->answer_result;
}

static void
validate_work_done(void *arg, isc_result_t result) {
	dns_validator_t *val = arg;
	isc_work_done_cb done_cb = val->offloaded_work.done_cb;
	bool tombstoned = (val->offloaded_work.handle == NULL);

	val->offloaded_work.done_cb = NULL;
	val->offloaded_work.handle = NULL;

	/* Crypto work items never suspend themselves. */
	INSIST(result != DNS_R_WAIT);

	if (tombstoned) {
		/*
		 * The work callback never ran; the cancel path owns the
		 * unwind.
		 */
	} else if (CANCELING(val)) {
		validator_cancel_finish(val);
	} else {
		done_cb(val, result);
	}

	dns_validator_detach(&val); /* validate_work_enqueue */
}

static void
validate_work_cancel(void *arg) {
	dns_validator_t *val = arg;

	/*
	 * The job was canceled while it was still queued, so unwind the
	 * validation immediately. The tombstone completion keeps the work-owned
	 * validator reference until it is safe to release the embedded work
	 * state.
	 */
	validator_cancel_finish(val);

	/* Release the reference taken for this prompt cancellation callback. */
	dns_validator_detach(&val);
}

static isc_result_t
validate_work_enqueue(dns_validator_t *val, isc_work_cb cb,
		      isc_work_done_cb done_cb) {
	REQUIRE(val->offloaded_work.handle == NULL);
	REQUIRE(val->offloaded_work.done_cb == NULL);
	REQUIRE(done_cb != NULL);

	val->offloaded_work.done_cb = done_cb;

	dns_validator_ref(val);
	val->offloaded_work.handle = isc_work_enqueue(
		val->loop, ISC_WORKLANE_FAST, cb, validate_work_done, val);
	return DNS_R_WAIT;
}

static bool
needs_insecurity_proof(dns_validator_t *val, isc_result_t result) {
	return result == DNS_R_NOVALIDSIG &&
	       (val->attributes & VALATTR_TRIEDVERIFY) == 0;
}

static isc_result_t
validate_result(dns_validator_t *val, isc_result_t result) {
	if (needs_insecurity_proof(val, result)) {
		validator_log(val, ISC_LOG_DEBUG(3),
			      "falling back to insecurity proof");
		result = proveunsecure(val, false, false, false);
		if (result == DNS_R_NOTINSECURE) {
			result = DNS_R_NOVALIDSIG;
		}
	}

	return result;
}

/*%
 * Check whether this DNSKEY (keyrdata) signed the DNSKEY RRset
 * (val->rdataset).
 */
static isc_result_t
check_signer(dns_validator_t *val, dns_rdata_t *keyrdata, uint16_t keyid,
	     dns_secalg_t algorithm) {
	isc_result_t result;
	dns_rdata_rrsig_t sig;
	dst_key_t *dstkey = NULL;
	dns_rdataset_t rdataset = DNS_RDATASET_INIT;

	RETERR(dns_dnssec_keyfromrdata(dns_name(val->name), keyrdata,
				       val->view->mctx, &dstkey));

	dns_rdataset_clone(val->sigrdataset, &rdataset);
	DNS_RDATASET_FOREACH(&rdataset) {
		dns_rdata_t rdata = DNS_RDATA_INIT;

		dns_rdataset_current(&rdataset, &rdata);
		result = dns_rdata_tostruct(&rdata, &sig);
		RUNTIME_CHECK(result == ISC_R_SUCCESS);
		if (keyid != sig.keyid || algorithm != sig.algorithm) {
			continue;
		}
		result = verify(val, dstkey, &rdata, sig.keyid);
		if (result == ISC_R_SUCCESS || result == ISC_R_QUOTA) {
			dns_rdataset_disassociate(&rdataset);
			dst_key_free(&dstkey);
			return result;
		}
	}

	dns_rdataset_disassociate(&rdataset);
	dst_key_free(&dstkey);

	return ISC_R_NOMORE;
}

/*
 * get_dsset() is called to look up a DS RRset corresponding to the name
 * of a DNSKEY record, either in the cache or, if necessary, by starting a
 * fetch. This is done in the context of validating a zone key to build a
 * trust chain.
 *
 * Returns:
 * \li	ISC_R_COMPLETE		a DS has not been found; the caller should
 *				stop trying to validate the zone key and
 *				return the result code in '*resp'.
 * \li	DNS_R_CONTINUE		a DS has been found and the caller may
 * 				continue the zone key validation.
 */
static isc_result_t
get_dsset(dns_validator_t *val, isc_result_t *resp) {
	isc_result_t result;

	result = view_find(val, dns_name(val->name), dns_rdatatype_ds);
	switch (result) {
	case ISC_R_SUCCESS:
		/*
		 * We have a DS RRset.
		 */
		val->dsset = &val->frdataset;
		if (DNS_TRUST_PENDING(val->frdataset.trust) ||
		    DNS_TRUST_ANSWER(val->frdataset.trust))
		{
			/*
			 * ... which is signed but not yet validated.
			 */
			*resp = create_validator(
				val, val->name, dns_rdatatype_ds,
				&val->frdataset, &val->fsigrdataset,
				validator_callback_ds);

			return ISC_R_COMPLETE;
		}
		break;

	case ISC_R_NOTFOUND:
		/*
		 * We don't have the DS.  Find it.
		 */
		*resp = create_ds_fetch(val, val->name);

		return ISC_R_COMPLETE;

	case DNS_R_NCACHENXDOMAIN:
	case DNS_R_NCACHENXRRSET:
	case DNS_R_EMPTYNAME:
	case DNS_R_NXDOMAIN:
	case DNS_R_NXRRSET:
	case DNS_R_CNAME:
		/*
		 * The DS does not exist.
		 */
		disassociate_rdatasets(val);
		validator_log(val, ISC_LOG_DEBUG(2), "no DS record");
		*resp = DNS_R_NOVALIDSIG;
		return ISC_R_COMPLETE;

	case DNS_R_BROKENCHAIN:
		*resp = result;
		return ISC_R_COMPLETE;

	default:
		break;
	}

	return DNS_R_CONTINUE;
}

static isc_result_t
validate_dnskey_dsset(dns_validator_t *val) {
	dns_rdata_t dsrdata = DNS_RDATA_INIT;
	dns_rdata_t keyrdata = DNS_RDATA_INIT;
	isc_result_t result;
	dns_rdata_ds_t ds;
	dns_rdata_dnskey_t key;
	unsigned char *data = 0;
	unsigned int datalen = 0;

	dns_rdataset_current(val->dsset, &dsrdata);
	result = dns_rdata_tostruct(&dsrdata, &ds);
	RUNTIME_CHECK(result == ISC_R_SUCCESS);

	if (ds.digest_type == DNS_DSDIGEST_SHA1 && val->digest_sha1 == false) {
		return DNS_R_BADALG;
	}

	if (!dns_resolver_ds_digest_supported(
		    val->view->resolver, dns_name(val->name), ds.digest_type))
	{
		if (val->unsupported_digest == 0) {
			val->unsupported_digest = ds.digest_type;
		}
		return DNS_R_BADALG;
	}

	switch (ds.algorithm) {
	case DNS_KEYALG_PRIVATEDNS:
	case DNS_KEYALG_PRIVATEOID:
		switch (ds.digest_type) {
#if defined(DNS_DSDIGEST_SHA256PRIVATE) && defined(DNS_DSDIGEST_SHA384PRIVATE)
		case DNS_DSDIGEST_SHA256PRIVATE:
		case DNS_DSDIGEST_SHA384PRIVATE:
			data = ds.digest;
			datalen = ds.length;
			break;
#endif
		default:
			break;
		}
		break;
	default:
		break;
	}

	if (data != NULL || (ds.algorithm != DNS_KEYALG_PRIVATEDNS &&
			     ds.algorithm != DNS_KEYALG_PRIVATEOID))
	{
		if (!dns_resolver_algorithm_supported(
			    val->view->resolver, dns_name(val->name),
			    ds.algorithm, data, datalen))
		{
			if (val->unsupported_algorithm == 0) {
				val->unsupported_algorithm = ds.algorithm;
			}
			return DNS_R_BADALG;
		}
	}

	val->matchds_attempts++;

	/*
	 * Matching one DS against the DNSKEY RRset derives a key tag for
	 * every DNSKEY, so each DS that reaches this point costs one key-tag
	 * computation per key.  Bound the accumulated DS-by-DNSKEY work at
	 * DS_DNSKEY_COMBINATIONS_PER_VALIDATION key tags per allowed
	 * validation and stop once it is exceeded, so a flood of mismatched
	 * (or matching but unsigned) DS records cannot force unbounded
	 * matching.  Ignored DS (unsupported digest or algorithm) return
	 * above without being counted.  A trust-anchor dsset is locally
	 * configured, not attacker supplied, and its rdataset has no count
	 * method.
	 */
	if (val->nvalidations != NULL && val->dsset != &val->fdsset) {
		size_t keycount = dns_rdataset_count(val->rdataset);

		if ((size_t)val->matchds_attempts * keycount >
		    (size_t)isc_counter_getlimit(val->nvalidations) *
			    DS_DNSKEY_COMBINATIONS_PER_VALIDATION)
		{
			val->attributes |= VALATTR_MAXVALIDATIONS;
			return ISC_R_QUOTA;
		}
	}

	/*
	 * Find the DNSKEY matching the DS...
	 */
	result = dns_dnssec_matchdskey(dns_name(val->name), &dsrdata,
				       val->rdataset, &keyrdata);
	if (result != ISC_R_SUCCESS) {
		val->validation_attempts++;
		validator_log(val, ISC_LOG_DEBUG(3), "no DNSKEY matching DS");
		validator_addede(val, DNS_EDE_DNSKEYMISSING,
				 "DNSKEY found but not matching DS");
		/*
		 * A DS that matches no DNSKEY is wasted key-tag matching
		 * work; count it against the validation quota so a flood of
		 * mismatched DS records cannot force unbounded matching.
		 */
		consume_validation(val);
		if (over_max_validations(val)) {
			return ISC_R_QUOTA;
		}
		return DNS_R_NOKEYMATCH;
	}

	/*
	 * Figure out if the private algorithm is supported now that we have
	 * found a matching dnskey.
	 */
	dns_rdata_tostruct(&keyrdata, &key);
	if (data == NULL && (ds.algorithm == DNS_KEYALG_PRIVATEDNS ||
			     ds.algorithm == DNS_KEYALG_PRIVATEOID))
	{
		if (!dns_resolver_algorithm_supported(
			    val->view->resolver, dns_name(val->name),
			    key.algorithm, key.data, key.datalen))
		{
			if (val->unsupported_algorithm == 0) {
				val->unsupported_algorithm = key.algorithm;
				/*
				 * XXXMPA Save PRIVATEOID / PRIVATEDNS here.
				 */
			}
			return DNS_R_BADALG;
		}
	}

	val->validation_attempts++;

	/*
	 * ... and check that it signed the DNSKEY RRset.
	 */
	result = check_signer(val, &keyrdata, ds.key_tag, ds.algorithm);
	switch (result) {
	case ISC_R_SUCCESS:
	case ISC_R_CANCELED:
	case ISC_R_SHUTTINGDOWN:
	case ISC_R_QUOTA:
		return result;
	default:
		validator_log(val, ISC_LOG_DEBUG(3),
			      "no RRSIG matching DS key");

		return DNS_R_NOVALIDSIG;
	}
}

/*%
 * Attempt to verify the DNSKEY RRset against each DS record until one
 * validates or the DS set is exhausted.
 *
 * Runs on a worker thread: everything here operates on validator-owned
 * memory only (the DS and DNSKEY rdatasets, the RRSIG rdataset clone and
 * the validation counters).  It must not consult the view, the cache or
 * the key table -- their locks are contended by the query path on the
 * loops.
 */
static isc_result_t
validate_dnskey_dsset_work(void *arg) {
	dns_validator_t *val = arg;
	isc_result_t result;

	for (result = dns_rdataset_first(val->dsset); result == ISC_R_SUCCESS;
	     result = dns_rdataset_next(val->dsset))
	{
		if (CANCELED(val) || CANCELING(val)) {
			result = ISC_R_CANCELED;
			break;
		}

		result = validate_dnskey_dsset(val);

		/*
		 * A DS that matched no DNSKEY, or matched one that did not
		 * sign the RRset (for example a standby KSK), is not a
		 * validation failure: mismatched DS records are already
		 * charged against the quota in validate_dnskey_dsset() and
		 * signature failures inside verify().  Continue until we
		 * have success or no more data.
		 */
		if (result == ISC_R_SUCCESS || result == ISC_R_CANCELED ||
		    result == ISC_R_SHUTTINGDOWN || result == ISC_R_QUOTA)
		{
			break;
		}
	}

	return result;
}

/*%
 * The DS-set verification work item has finished; conclude the DNSKEY
 * validation on the loop.
 */
static void
validate_dnskey_done(void *arg, isc_result_t result) {
	dns_validator_t *val = arg;

	if (val->validation_attempts != 0) {
		val->unsupported_algorithm = 0;
		val->unsupported_digest = 0;
	}

	switch (result) {
	case ISC_R_CANCELED:
	case ISC_R_SHUTTINGDOWN:
	case ISC_R_QUOTA:
		/* Abort, abort, abort! */
		break;
	case ISC_R_SUCCESS:
		marksecure(val, "validate_dnskey (DS)");
		break;
	case ISC_R_NOMORE:
		if (val->unsupported_algorithm != 0 ||
		    val->unsupported_digest != 0)
		{
			validator_log(val, ISC_LOG_DEBUG(3),
				      "no supported algorithm/digest (DS)");
			result = markanswer(val, "validate_dnskey (3)");
			validate_extendederror(val);
			break;
		}
		FALLTHROUGH;
	default:
		validator_log(val, ISC_LOG_INFO,
			      "no valid signature found (DS)");
		result = DNS_R_NOVALIDSIG;
		break;
	}

	if (val->dsset == &val->fdsset) {
		val->dsset = NULL;
		dns_rdataset_disassociate(&val->fdsset);
	}

	result = validate_result(val, result);
	validator_done(val, result);
}

static isc_result_t
validate_dnskey(dns_validator_t *val) {
	isc_result_t result = ISC_R_SUCCESS;
	dns_keynode_t *keynode = NULL;
	dns_rdata_ds_t ds;

	if (CANCELED(val) || CANCELING(val)) {
		CLEANUP(ISC_R_CANCELED);
	}

	/*
	 * If we don't already have a DS RRset, check to see if there's
	 * a DS style trust anchor configured for this key.
	 */
	if (val->dsset == NULL) {
		result = dns_keytable_find(val->keytable, dns_name(val->name),
					   &keynode);
		if (result == ISC_R_SUCCESS) {
			if (dns_keynode_dsset(keynode, &val->fdsset)) {
				val->dsset = &val->fdsset;
			}
			dns_keynode_detach(&keynode);
		}
	}

	/*
	 * No trust anchor for this name, so we look up the DS at the parent.
	 */
	if (val->dsset == NULL) {
		isc_result_t tresult = ISC_R_SUCCESS;

		/*
		 * If this is the root name and there was no trust anchor,
		 * we can give up now, since there's no DS at the root.
		 */
		if (dns_name_isroot(dns_linkedname_name(val->name))) {
			if ((val->attributes & VALATTR_TRIEDVERIFY) != 0) {
				validator_log(val, ISC_LOG_DEBUG(3),
					      "root key failed to validate");
			} else {
				validator_log(val, ISC_LOG_DEBUG(3),
					      "no trusted root key");
			}
			CLEANUP(DNS_R_NOVALIDSIG);
		}

		/*
		 * Look up the DS RRset for this name.
		 */
		result = get_dsset(val, &tresult);
		if (result == ISC_R_COMPLETE) {
			result = tresult;
			goto cleanup;
		}
	}

	/*
	 * We have a DS set.
	 */
	INSIST(val->dsset != NULL);

	if (val->dsset->trust < dns_trust_secure) {
		result = markanswer(val, "validate_dnskey (2)");
		goto cleanup;
	}

	/*
	 * If DNS_DSDIGEST_SHA256 or DNS_DSDIGEST_SHA384 is present we
	 * are required to prefer it over DNS_DSDIGEST_SHA1.  This in
	 * practice means that we need to ignore DNS_DSDIGEST_SHA1 if a
	 * DNS_DSDIGEST_SHA256 or DNS_DSDIGEST_SHA384 is present.
	 */
	val->digest_sha1 = true;
	DNS_RDATASET_FOREACH(val->dsset) {
		dns_rdata_t dsrdata = DNS_RDATA_INIT;
		dns_rdataset_current(val->dsset, &dsrdata);
		result = dns_rdata_tostruct(&dsrdata, &ds);
		RUNTIME_CHECK(result == ISC_R_SUCCESS);

		if (!dns_resolver_ds_digest_supported(val->view->resolver,
						      dns_name(val->name),
						      ds.digest_type))
		{
			continue;
		}

		if (!dns_resolver_algorithm_supported(val->view->resolver,
						      dns_name(val->name),
						      ds.algorithm, NULL, 0))
		{
			continue;
		}

		if ((ds.digest_type == DNS_DSDIGEST_SHA256 &&
		     ds.length == ISC_SHA256_DIGESTLENGTH) ||
		    (ds.digest_type == DNS_DSDIGEST_SHA384 &&
		     ds.length == ISC_SHA384_DIGESTLENGTH))
		{
			val->digest_sha1 = false;
			break;
		}
	}

	/*
	 * Look through the DS record and find the keys that can sign the
	 * key set and the matching signature.  For each such key, attempt
	 * verification.
	 */
	val->unsupported_algorithm = 0;
	val->unsupported_digest = 0;

	/*
	 * Offload the DS-set verification; validate_dnskey_done() concludes
	 * the DNSKEY validation from there.
	 */
	return validate_work_enqueue(val, validate_dnskey_dsset_work,
				     validate_dnskey_done);

cleanup:
	if (val->dsset == &val->fdsset) {
		val->dsset = NULL;
		dns_rdataset_disassociate(&val->fdsset);
	}

	return result;
}

/*%
 * val_rdataset_first and val_rdataset_next provide iteration methods
 * that hide whether we are iterating across the AUTHORITY section of
 * a message, or a negative cache rdataset.
 */
static isc_result_t
val_rdataset_first(dns_validator_t *val, dns_linkedname_t **namep,
		   dns_rdataset_t **rdatasetp) {
	dns_message_t *message = val->message;
	isc_result_t result = ISC_R_SUCCESS;

	REQUIRE(rdatasetp != NULL);
	REQUIRE(namep != NULL);
	if (message == NULL) {
		REQUIRE(*rdatasetp != NULL);
		REQUIRE(*namep != NULL);
	} else {
		REQUIRE(*rdatasetp == NULL);
		REQUIRE(*namep == NULL);
	}

	if (message != NULL) {
		RETERR(dns_message_firstname(message, DNS_SECTION_AUTHORITY));
		dns_message_currentname(message, DNS_SECTION_AUTHORITY, namep);
		*rdatasetp = ISC_LIST_HEAD((*namep)->list);
		INSIST(*rdatasetp != NULL);
	} else {
		result = dns_rdataset_first(val->rdataset);
		if (result == ISC_R_SUCCESS) {
			dns_ncache_current(val->rdataset, dns_name(*namep),
					   *rdatasetp);
		}
	}

	return result;
}

static isc_result_t
val_rdataset_next(dns_validator_t *val, dns_linkedname_t **namep,
		  dns_rdataset_t **rdatasetp) {
	dns_message_t *message = val->message;
	isc_result_t result = ISC_R_SUCCESS;

	REQUIRE(rdatasetp != NULL && *rdatasetp != NULL);
	REQUIRE(namep != NULL && *namep != NULL);

	if (message != NULL) {
		dns_rdataset_t *rdataset = *rdatasetp;
		rdataset = ISC_LIST_NEXT(rdataset, link);
		if (rdataset == NULL) {
			*namep = NULL;
			result = dns_message_nextname(message,
						      DNS_SECTION_AUTHORITY);
			if (result == ISC_R_SUCCESS) {
				dns_message_currentname(
					message, DNS_SECTION_AUTHORITY, namep);
				rdataset = ISC_LIST_HEAD((*namep)->list);
				INSIST(rdataset != NULL);
			}
		}
		*rdatasetp = rdataset;
	} else {
		dns_rdataset_disassociate(*rdatasetp);
		result = dns_rdataset_next(val->rdataset);
		if (result == ISC_R_SUCCESS) {
			dns_ncache_current(val->rdataset, dns_name(*namep),
					   *rdatasetp);
		}
	}
	return result;
}

static dns_rdataset_t *
find_sigrdataset(const dns_linkedname_t *name, dns_rdatatype_t covers) {
	for (dns_rdataset_t *sigrdataset = ISC_LIST_HEAD(name->list);
	     sigrdataset != NULL;
	     sigrdataset = ISC_LIST_NEXT(sigrdataset, link))
	{
		if (sigrdataset->type == dns_rdatatype_rrsig &&
		    sigrdataset->covers == covers)
		{
			return sigrdataset;
		}
	}
	return NULL;
}

/*%
 * Return ISC_R_SUCCESS if every RRSIG covering an NSEC is signed by 'zonename'.
 */
static isc_result_t
valid_nsec_signer(dns_validator_t *val, dns_linkedname_t *name,
		  dns_name_t *zonename) {
	isc_result_t result = DNS_R_NOVALIDNSEC;
	dns_rdataset_t sigset = DNS_RDATASET_INIT;
	dns_rdataset_t *sigrdataset = NULL;

	if (zonename == NULL || dns_name_empty(zonename)) {
		return DNS_R_EMPTYNAME;
	}

	if (val->message != NULL) {
		sigrdataset = find_sigrdataset(name, dns_rdatatype_nsec);
		if (sigrdataset == NULL) {
			return DNS_R_NOVALIDNSEC;
		}
	} else {
		RETERR(dns_ncache_getsigrdataset(val->rdataset, dns_name(name),
						 dns_rdatatype_nsec, &sigset));

		sigrdataset = &sigset;
	}

	if (sigrdataset->trust != dns_trust_secure) {
		result = DNS_R_NOVALIDNSEC;
		goto cleanup;
	}

	DNS_RDATASET_FOREACH(sigrdataset) {
		dns_rdata_t rdata = DNS_RDATA_INIT;
		dns_rdata_rrsig_t sig = { 0 };

		dns_rdataset_current(sigrdataset, &rdata);
		CHECK(dns_rdata_tostruct(&rdata, &sig));

		bool equal = dns_name_equal(zonename, &sig.signer);
		if (!equal) {
			validator_log(val, ISC_LOG_DEBUG(3),
				      "ignoring NSEC wildcard proof from a "
				      "different zone");
			result = DNS_R_NOVALIDNSEC;
			goto cleanup;
		}
	}

cleanup:
	if (sigrdataset == &sigset) {
		dns_rdataset_cleanup(&sigset);
	}
	return result;
}

/*%
 * Look for NODATA at the wildcard and NOWILDCARD proofs in the
 * previously validated NSEC records.  As these proofs are mutually
 * exclusive we stop when one is found.
 *
 * Returns
 * \li	ISC_R_SUCCESS
 */
static isc_result_t
checkwildcard(dns_validator_t *val, dns_rdatatype_t type,
	      dns_name_t *zonename) {
	dns_linkedname_t *name;
	dns_linkedname_t tname_wl = DNS_LINKEDNAME_INITEMPTY;
	dns_name_t *wild = dns_name(&val->wild);
	isc_result_t result;
	bool exists, data;
	char namebuf[DNS_NAME_FORMATSIZE];
	dns_rdataset_t *rdataset, trdataset = DNS_RDATASET_INIT;

	if (dns_name_empty(wild)) {
		validator_log(val, ISC_LOG_DEBUG(3),
			      "in checkwildcard: no wildcard to check");
		return ISC_R_SUCCESS;
	}

	dns_name_format(wild, namebuf, sizeof(namebuf));
	validator_log(val, ISC_LOG_DEBUG(3), "in checkwildcard: %s", namebuf);

	if (val->message == NULL) {
		name = &tname_wl;
		rdataset = &trdataset;
	} else {
		name = NULL;
		rdataset = NULL;
	}

	for (result = val_rdataset_first(val, &name, &rdataset);
	     result == ISC_R_SUCCESS;
	     result = val_rdataset_next(val, &name, &rdataset))
	{
		if (rdataset->type != type ||
		    rdataset->trust != dns_trust_secure)
		{
			continue;
		}

		if ((!NEEDNODATA(val) && !NEEDNOWILDCARD(val)) ||
		    FOUNDNODATA(val) || FOUNDNOWILDCARD(val))
		{
			continue;
		}

		dns_linkedname_t **proofs = val->proofs;
		switch (rdataset->type) {
		case dns_rdatatype_nsec:
			result = valid_nsec_signer(val, name, zonename);
			if (result != ISC_R_SUCCESS) {
				continue;
			}
			result = dns_nsec_noexistnodata(
				val->type, wild, name, rdataset, &exists, &data,
				NULL, validator_log, val);

			if (result != ISC_R_SUCCESS) {
				continue;
			}
			break;
		case dns_rdatatype_nsec3:
			result = dns_nsec3_noexistnodata(
				val->type, wild, name, rdataset, zonename,
				&exists, &data, NULL, NULL, NULL, NULL, NULL,
				validator_log, val);
			if (result != ISC_R_SUCCESS) {
				continue;
			}
			break;
		default:
			continue;
		}

		if (exists && !data) {
			val->attributes |= VALATTR_FOUNDNODATA;
		}
		if (exists && !data && NEEDNODATA(val)) {
			proofs[DNS_VALIDATOR_NODATAPROOF] = name;
		}
		if (!exists) {
			val->attributes |= VALATTR_FOUNDNOWILDCARD;
		}
		if (!exists && NEEDNOQNAME(val)) {
			proofs[DNS_VALIDATOR_NOWILDCARDPROOF] = name;
		}
		break;
	}
	if (result == ISC_R_NOMORE) {
		result = ISC_R_SUCCESS;
	}
	dns_rdataset_cleanup(&trdataset);
	return result;
}

/*
 * Look for the needed proofs for a negative or wildcard response
 * from a zone using NSEC3, and set flags in the validator as they
 * are found.
 */
static isc_result_t
findnsec3proofs(dns_validator_t *val) {
	dns_linkedname_t tname_wl = DNS_LINKEDNAME_INITEMPTY;
	dns_linkedname_t *name = (val->message == NULL) ? &tname_wl : NULL;
	isc_result_t result;
	dns_rdataset_t trdataset = DNS_RDATASET_INIT;
	dns_rdataset_t *rdataset = (val->message == NULL) ? &trdataset : NULL;
	dns_fixedname_t fclosest, fnearest, fzonename;
	dns_name_t *closest = dns_fixedname_initname(&fclosest);
	dns_name_t *nearest = dns_fixedname_initname(&fnearest);
	dns_name_t *zonename = dns_fixedname_initname(&fzonename);
	dns_name_t *closestp = NULL;
	dns_linkedname_t **proofs = val->proofs;
	bool exists, data, optout, unknown, setnearest;

	for (result = val_rdataset_first(val, &name, &rdataset);
	     result == ISC_R_SUCCESS;
	     result = val_rdataset_next(val, &name, &rdataset))
	{
		if (rdataset->type != dns_rdatatype_nsec3 ||
		    rdataset->trust != dns_trust_secure)
		{
			continue;
		}

		result = dns_nsec3_noexistnodata(
			val->type, val->name, name, rdataset, zonename, NULL,
			NULL, NULL, NULL, NULL, NULL, NULL, validator_log, val);
		if (result != ISC_R_IGNORE && result != ISC_R_SUCCESS) {
			CLEANUP(result);
		}
	}
	if (dns_name_empty(zonename)) {
		CLEANUP(ISC_R_SUCCESS);
	}

	/*
	 * If the val->closest is set then we want to use it otherwise
	 * we need to discover it.
	 */
	if (!dns_name_empty(dns_fixedname_name(&val->closest))) {
		char namebuf[DNS_NAME_FORMATSIZE];

		dns_name_format(&val->closest, namebuf, sizeof(namebuf));
		validator_log(val, ISC_LOG_DEBUG(3),
			      "closest encloser from wildcard signature '%s'",
			      namebuf);
		dns_name_copy(&val->closest, closest);
		closestp = NULL;
	} else {
		closestp = closest;
	}

	for (result = val_rdataset_first(val, &name, &rdataset);
	     result == ISC_R_SUCCESS;
	     result = val_rdataset_next(val, &name, &rdataset))
	{
		if (rdataset->type != dns_rdatatype_nsec3 ||
		    rdataset->trust != dns_trust_secure)
		{
			continue;
		}

		/*
		 * We process all NSEC3 records to find the closest
		 * encloser and nearest name to the closest encloser.
		 */
		setnearest = false;
		optout = false;
		unknown = false;
		result = dns_nsec3_noexistnodata(
			val->type, val->name, name, rdataset, zonename, &exists,
			&data, &optout, &unknown, &setnearest, closestp,
			nearest, validator_log, val);
		if (unknown) {
			val->attributes |= VALATTR_FOUNDUNKNOWN;
		}
		if (result == DNS_R_NSEC3ITERRANGE) {
			/*
			 * We don't really know which NSEC3 record provides
			 * which proof.  Just populate them.
			 */
			if (NEEDNOQNAME(val) &&
			    proofs[DNS_VALIDATOR_NOQNAMEPROOF] == NULL)
			{
				proofs[DNS_VALIDATOR_NOQNAMEPROOF] = name;
				val->noqnametype = dns_rdatatype_nsec3;
			} else if (NEEDNODATA(val) &&
				   proofs[DNS_VALIDATOR_NODATAPROOF] == NULL)
			{
				proofs[DNS_VALIDATOR_NODATAPROOF] = name;
			} else if (NEEDNOWILDCARD(val) &&
				   proofs[DNS_VALIDATOR_NOWILDCARDPROOF] ==
					   NULL)
			{
				proofs[DNS_VALIDATOR_NOWILDCARDPROOF] = name;
			}
			CLEANUP(result);
		}
		if (result != ISC_R_SUCCESS) {
			continue;
		}
		if (exists && !data && NEEDNODATA(val)) {
			val->attributes |= VALATTR_FOUNDNODATA;
			proofs[DNS_VALIDATOR_NODATAPROOF] = name;
		}
		if (!exists && setnearest) {
			val->attributes |= VALATTR_FOUNDNOQNAME;
			proofs[DNS_VALIDATOR_NOQNAMEPROOF] = name;
			val->noqnametype = dns_rdatatype_nsec3;
			if (optout) {
				val->attributes |= VALATTR_FOUNDOPTOUT;
			}
		}
	}
	if (result == ISC_R_NOMORE) {
		result = ISC_R_SUCCESS;
	}

	/*
	 * To know we have a valid noqname and optout proofs we need to also
	 * have a valid closest encloser.  Otherwise we could still be looking
	 * at proofs from the parent zone.
	 */
	dns_name_t *wildsigner = dns_name(&val->wildsigner);
	if (!dns_name_empty(closest) &&
	    dns_name_countlabels(nearest) ==
		    dns_name_countlabels(closest) + 1 &&
	    dns_name_issubdomain(nearest, closest) &&
	    (dns_name_empty(wildsigner) ||
	     dns_name_equal(zonename, wildsigner)))
	{
		val->attributes |= VALATTR_FOUNDCLOSEST;
		result = dns_name_concatenate(dns_wildcardname, closest,
					      dns_name(&val->wild));
		RUNTIME_CHECK(result == ISC_R_SUCCESS);
	} else {
		val->attributes &= ~VALATTR_FOUNDNOQNAME;
		val->attributes &= ~VALATTR_FOUNDOPTOUT;
		proofs[DNS_VALIDATOR_NOQNAMEPROOF] = NULL;
	}

	/*
	 * Do we need to check for the wildcard?
	 */
	if (FOUNDNOQNAME(val) && FOUNDCLOSEST(val) &&
	    ((NEEDNODATA(val) && !FOUNDNODATA(val)) || NEEDNOWILDCARD(val)))
	{
		result = checkwildcard(val, dns_rdatatype_nsec3, zonename);
	}

cleanup:
	dns_rdataset_cleanup(&trdataset);
	return result;
}

/*
 * Start a validator for negative response data.
 *
 * Returns:
 * \li	DNS_R_CONTINUE	Validation skipped, continue
 * \li	DNS_R_WAIT	Validation is in progress
 *
 * \li	Other return codes indicate failure.
 */
static isc_result_t
validate_neg_rrset(dns_validator_t *val, dns_linkedname_t *name,
		   dns_rdataset_t *rdataset, dns_rdataset_t *sigrdataset) {
	/*
	 * If a signed zone is missing the zone key, bad
	 * things could happen.  A query for data in the zone
	 * would lead to a query for the zone key, which
	 * would return a negative answer, which would contain
	 * an SOA and an NSEC signed by the missing key, which
	 * would trigger another query for the DNSKEY (since
	 * the first one is still in progress), and go into an
	 * infinite loop.  Avoid that.
	 */
	if (val->type == dns_rdatatype_dnskey &&
	    rdataset->type == dns_rdatatype_nsec &&
	    dns_name_equal(name, val->name))
	{
		dns_rdata_t nsec = DNS_RDATA_INIT;

		RETERR(dns_rdataset_first(rdataset));
		dns_rdataset_current(rdataset, &nsec);
		if (dns_nsec_typepresent(&nsec, dns_rdatatype_soa)) {
			return DNS_R_CONTINUE;
		}
	}

	if (rdataset->type != dns_rdatatype_nsec &&
	    DNS_TRUST_SECURE(rdataset->trust))
	{
		/*
		 * The negative response data is already verified.
		 * We skip NSEC records, because they require special
		 * processing in validator_callback_nsec().
		 */
		return DNS_R_CONTINUE;
	}

	val->nxset = rdataset;
	val->authcount++;

	return create_validator(val, name, rdataset->type, rdataset,
				sigrdataset, validator_callback_nsec);
}

/*%
 * Validate the authority section records.
 */
static isc_result_t
validate_authority(dns_validator_t *val, bool resume) {
	dns_linkedname_t *name;
	dns_message_t *message = val->message;
	isc_result_t result;

	if (!resume) {
		result = dns_message_firstname(message, DNS_SECTION_AUTHORITY);
	} else {
		result = ISC_R_SUCCESS;
	}

	for (; result == ISC_R_SUCCESS;
	     result = dns_message_nextname(message, DNS_SECTION_AUTHORITY))
	{
		dns_rdataset_t *rdataset = NULL, *sigrdataset = NULL;

		name = NULL;
		dns_message_currentname(message, DNS_SECTION_AUTHORITY, &name);
		if (resume) {
			rdataset = ISC_LIST_NEXT(val->nxset, link);
			val->nxset = NULL;
			resume = false;
		} else {
			rdataset = ISC_LIST_HEAD(name->list);
		}

		for (; rdataset != NULL;
		     rdataset = ISC_LIST_NEXT(rdataset, link))
		{
			if (rdataset->type == dns_rdatatype_rrsig) {
				continue;
			}

			sigrdataset = find_sigrdataset(name, rdataset->type);

			result = validate_neg_rrset(val, name, rdataset,
						    sigrdataset);
			if (result != DNS_R_CONTINUE) {
				return result;
			}
		}
	}
	if (result == ISC_R_NOMORE) {
		result = ISC_R_SUCCESS;
	}
	return result;
}

/*%
 * Validate negative cache elements.
 */
static isc_result_t
validate_ncache(dns_validator_t *val, bool resume) {
	dns_linkedname_t *name;
	isc_result_t result;

	if (!resume) {
		result = dns_rdataset_first(val->rdataset);
	} else {
		result = dns_rdataset_next(val->rdataset);
	}

	for (; result == ISC_R_SUCCESS;
	     result = dns_rdataset_next(val->rdataset))
	{
		dns_rdataset_t *rdataset, *sigrdataset = NULL;

		disassociate_rdatasets(val);

		name = dns_fixedname_initlinkedname(&val->fname);
		rdataset = &val->frdataset;
		dns_ncache_current(val->rdataset, dns_name(name), rdataset);

		if (val->frdataset.type == dns_rdatatype_rrsig) {
			continue;
		}

		result = dns_ncache_getsigrdataset(
			val->rdataset, dns_name(name), rdataset->type,
			&val->fsigrdataset);
		if (result == ISC_R_SUCCESS) {
			sigrdataset = &val->fsigrdataset;
		}

		result = validate_neg_rrset(val, name, rdataset, sigrdataset);
		if (result != DNS_R_CONTINUE) {
			return result;
		}
	}
	if (result == ISC_R_NOMORE) {
		result = ISC_R_SUCCESS;
	}

	return result;
}

/*%
 * Prove a negative answer is good or that there is a NOQNAME when the
 * answer is from a wildcard.
 *
 * Loop through the authority section looking for NODATA, NOWILDCARD
 * and NOQNAME proofs in the NSEC records by calling
 * validator_callback_nsec().
 *
 * If the required proofs are found we are done.
 *
 * If the proofs are not found attempt to prove this is an unsecure
 * response.
 */
static isc_result_t
validate_nx(dns_validator_t *val, bool resume) {
	isc_result_t result;

	if (resume) {
		validator_log(val, ISC_LOG_DEBUG(3), "resuming validate_nx");
	}

	if (val->message == NULL) {
		result = validate_ncache(val, resume);
	} else {
		result = validate_authority(val, resume);
	}

	if (result != ISC_R_SUCCESS) {
		return result;
	}

	/*
	 * Do we only need to check for NOQNAME?  To get here we must have
	 * had a secure wildcard answer.
	 */
	if (!NEEDNODATA(val) && !NEEDNOWILDCARD(val) && NEEDNOQNAME(val)) {
		if (!FOUNDNOQNAME(val)) {
			result = findnsec3proofs(val);
			if (result == DNS_R_NSEC3ITERRANGE) {
				validator_log(val, ISC_LOG_DEBUG(3),
					      "%s: too many iterations",
					      __func__);
				markanswer(val, "validate_nx (3)");
				return ISC_R_SUCCESS;
			}
		}

		if (FOUNDNOQNAME(val) && FOUNDCLOSEST(val) && !FOUNDOPTOUT(val))
		{
			marksecure(val, "validate_nx (noqname proof found)");
			return ISC_R_SUCCESS;
		} else if (FOUNDOPTOUT(val) &&
			   !dns_name_empty(dns_fixedname_name(&val->wild)))
		{
			validator_log(val, ISC_LOG_DEBUG(3),
				      "optout proof found");
			val->optout = true;
			markanswer(val, "validate_nx (1)");
			return ISC_R_SUCCESS;
		} else if ((val->attributes & VALATTR_FOUNDUNKNOWN) != 0) {
			validator_log(val, ISC_LOG_DEBUG(3),
				      "unknown NSEC3 hash algorithm found");
			markanswer(val, "validate_nx (2)");
			return ISC_R_SUCCESS;
		}

		validator_log(val, ISC_LOG_DEBUG(3), "noqname proof not found");
		return DNS_R_NOVALIDNSEC;
	}

	if (!FOUNDNOQNAME(val) && !FOUNDNODATA(val)) {
		result = findnsec3proofs(val);
		if (result == DNS_R_NSEC3ITERRANGE) {
			validator_log(val, ISC_LOG_DEBUG(3),
				      "%s: too many iterations", __func__);
			markanswer(val, "validate_nx (4)");
			return ISC_R_SUCCESS;
		}
	}

	/*
	 * Do we need to check for the wildcard?
	 */
	dns_name_t *nseczone = dns_fixedname_name(&val->nseczone);
	if (!dns_name_empty(nseczone) && FOUNDNOQNAME(val) &&
	    FOUNDCLOSEST(val) &&
	    ((NEEDNODATA(val) && !FOUNDNODATA(val)) || NEEDNOWILDCARD(val)))
	{
		RETERR(checkwildcard(val, dns_rdatatype_nsec, nseczone));
	}

	if ((NEEDNODATA(val) && (FOUNDNODATA(val) || FOUNDOPTOUT(val))) ||
	    (NEEDNOQNAME(val) && FOUNDNOQNAME(val) && NEEDNOWILDCARD(val) &&
	     FOUNDNOWILDCARD(val) && FOUNDCLOSEST(val)))
	{
		if ((val->attributes & VALATTR_FOUNDOPTOUT) != 0) {
			val->optout = true;
		}
		validator_log(val, ISC_LOG_DEBUG(3),
			      "nonexistence proof(s) found");
		if (val->message == NULL) {
			marksecure(val,
				   "validate_nx (nonexistence proofs found)");
		} else {
			val->secure = true;
		}
		return ISC_R_SUCCESS;
	}

	if (val->authfail != 0 && val->authcount == val->authfail) {
		return DNS_R_BROKENCHAIN;
	}

	return proveunsecure(val, false, false, false);
}

/*
 * Check if any of the DS records has a private DNSSEC algorithm.
 */
static bool
check_ds_private(dns_rdataset_t *rdataset) {
	dns_rdata_ds_t ds;
	isc_result_t result;

	for (result = dns_rdataset_first(rdataset); result == ISC_R_SUCCESS;
	     result = dns_rdataset_next(rdataset))
	{
		dns_rdata_t rdata = DNS_RDATA_INIT;
		dns_rdataset_current(rdataset, &rdata);
		result = dns_rdata_tostruct(&rdata, &ds);
		RUNTIME_CHECK(result == ISC_R_SUCCESS);
		if (ds.algorithm == DNS_KEYALG_PRIVATEDNS ||
		    ds.algorithm == DNS_KEYALG_PRIVATEOID)
		{
			return true;
		}
	}
	return false;
}

/*%
 * Check that DS rdataset has at least one record with
 * a supported algorithm and digest.
 */
static bool
check_ds_algs(dns_validator_t *val, dns_name_t *name,
	      dns_rdataset_t *dsrdataset, dns_rdataset_t *dnskeyset) {
	dns_rdata_ds_t ds;
	dns_rdata_dnskey_t key;
	bool seen_private = false;
	uint16_t key_tag = 0;
	uint8_t algorithm = 0;

	DNS_RDATASET_FOREACH(dsrdataset) {
		isc_result_t result;
		dns_rdata_t dsrdata = DNS_RDATA_INIT;
		dns_rdata_t keyrdata = DNS_RDATA_INIT;
		unsigned char *data = NULL;
		size_t datalen = 0;

		dns_rdataset_current(dsrdataset, &dsrdata);
		result = dns_rdata_tostruct(&dsrdata, &ds);
		RUNTIME_CHECK(result == ISC_R_SUCCESS);

		/*
		 * Look for a matching DNSKEY to find the PRIVATE
		 * DNSSEC algorithm.
		 */
		if (ds.algorithm == DNS_KEYALG_PRIVATEOID ||
		    ds.algorithm == DNS_KEYALG_PRIVATEDNS)
		{
			switch (ds.digest_type) {
#if defined(DNS_DSDIGEST_SHA256PRIVATE) && defined(DNS_DSDIGEST_SHA384PRIVATE)
			case DNS_DSDIGEST_SHA256PRIVATE:
			case DNS_DSDIGEST_SHA384PRIVATE:
				data = ds.digest;
				datalen = ds.length;
				break;
#endif
			case DNS_DSDIGEST_SHA1:
			case DNS_DSDIGEST_SHA256:
			case DNS_DSDIGEST_SHA384:
				if (dnskeyset == NULL) {
					algorithm = ds.algorithm;
					key_tag = ds.key_tag;
					seen_private = true;
					continue;
				}
				result = dns_dnssec_matchdskey(
					name, &dsrdata, dnskeyset, &keyrdata);
				if (result != ISC_R_SUCCESS) {
					algorithm = ds.algorithm;
					key_tag = ds.key_tag;
					seen_private = true;
					continue;
				}
				result = dns_rdata_tostruct(&keyrdata, &key);
				RUNTIME_CHECK(result == ISC_R_SUCCESS);
				data = key.data;
				datalen = key.datalen;
				break;
			default:
				break;
			}
		}

		if (dns_resolver_ds_digest_supported(val->view->resolver, name,
						     ds.digest_type) &&
		    dns_resolver_algorithm_supported(val->view->resolver, name,
						     ds.algorithm, data,
						     datalen))
		{
			return true;
		}
	}

	/*
	 * No unsupported alg/digest EDE error is raised here because the prove
	 * unsecure flow always runs after a validate/validatenx flow. So if an
	 * unsupported alg/digest was found while building the chain of trust,
	 * it would be raised already.
	 *
	 * If we have seen a private algorithm for which we couldn't find a
	 * DNSKEY nor extract it from the digest field we must assume the child
	 * zone is secure. With PRIVATEDNS and PRIVATEOID we can make that
	 * determination if we match a DNSKEY for every DS with these algorithms
	 * or extract the algorithm from the digest field. Since we don't know
	 * whether the private algorithm is unsupported or not, we are required
	 * to treat it as supported.
	 */
	if (seen_private) {
		char namebuf[DNS_NAME_FORMATSIZE];
		dns_name_format(name, namebuf, sizeof(namebuf));
		validator_log(val, ISC_LOG_INFO,
			      "No DNSKEY for %s/DS with %s algorithm, tag %u",
			      namebuf,
			      algorithm == DNS_KEYALG_PRIVATEDNS ? "PRIVATEDNS"
								 : "PRIVATEOID",
			      key_tag);
	}
	return seen_private;
}

/*%
 * seek_ds is called to look up DS rrsets at the label of val->name
 * indicated by val->labels. This is done while building an insecurity
 * proof, and so it will attempt validation of NXDOMAIN, NXRRSET or CNAME
 * responses.
 *
 * Returns:
 * \li	ISC_R_COMPLETE		a result has been determined and copied
 * 				into `*resp`; ISC_R_SUCCESS indicates that
 * 				the name has been proven insecure and any
 * 				other result indicates failure.
 * \li	DNS_R_CONTINUE		result is indeterminate; caller should
 * 				continue walking down labels.
 */
static isc_result_t
seek_ds(dns_validator_t *val, isc_result_t *resp) {
	isc_result_t result;
	char namebuf[DNS_NAME_FORMATSIZE];
	dns_fixedname_t fixedfound;
	dns_name_t *found = dns_fixedname_initname(&fixedfound);
	dns_linkedname_t *tname = dns_fixedname_initlinkedname(&val->fname);

	if (val->labels == dns_name_countlabels(val->name)) {
		dns_name_copy(val->name, dns_name(tname));
	} else {
		dns_name_split(dns_name(val->name), val->labels, NULL,
			       dns_name(tname));
	}

	if (isc_log_wouldlog(ISC_LOG_DEBUG(3))) {
		dns_name_format(tname, namebuf, sizeof(namebuf));
		validator_log(val, ISC_LOG_DEBUG(3),
			      "checking existence of DS at '%s'", namebuf);
	}

	result = view_find(val, dns_name(tname), dns_rdatatype_ds);
	switch (result) {
	case ISC_R_SUCCESS:
		/*
		 * There is a DS here.  If it's already been
		 * validated, continue walking down labels.
		 */
		if (val->frdataset.trust >= dns_trust_secure) {
			dns_rdataset_t *dssetp = &val->frdataset,
				       *keysetp = NULL;

			if (check_ds_private(&val->frdataset)) {
				dns_rdataset_cleanup(&val->dsrdataset);
				dns_rdataset_clone(&val->frdataset,
						   &val->dsrdataset);
				dssetp = &val->dsrdataset;
				dns_rdataset_disassociate(&val->frdataset);
				result = view_find(val, dns_name(tname),
						   dns_rdatatype_dnskey);
				switch (result) {
				case ISC_R_SUCCESS:
					keysetp = &val->frdataset;
					break;
				case ISC_R_NOTFOUND:
					/*
					 * We don't know anything about the
					 * DNSKEY.  Find it.
					 */
					*resp = create_dnskey_fetch(
						val, dns_name(tname));
					return ISC_R_COMPLETE;
				default:
					validator_log(val, ISC_LOG_DEBUG(3),
						      "no DNSKEY found (%s/DS)",
						      namebuf);
					break;
				}
			}
			if (!check_ds_algs(val, dns_name(tname), dssetp,
					   keysetp))
			{
				validator_log(
					val, ISC_LOG_DEBUG(3),
					"no supported algorithm/digest (%s/DS)",
					namebuf);
				*resp = markanswer(val, "seek_ds (1)");
				return ISC_R_COMPLETE;
			}

			break;
		}

		/*
		 * Otherwise, try to validate it now.
		 */
		*resp = create_validator(val, tname, dns_rdatatype_ds,
					 &val->frdataset, &val->fsigrdataset,
					 validator_callback_ds);

		return ISC_R_COMPLETE;

	case ISC_R_NOTFOUND:
		/*
		 * We don't know anything about the DS.  Find it.
		 */
		*resp = create_ds_fetch(val, tname);

		return ISC_R_COMPLETE;

	case DNS_R_NXRRSET:
	case DNS_R_NCACHENXRRSET:
		/*
		 * There is no DS.  If this is a delegation,
		 * we may be done.
		 *
		 * If we have "trust == answer" then this namespace
		 * has switched from insecure to should be secure.
		 */
		if (DNS_TRUST_PENDING(val->frdataset.trust) ||
		    DNS_TRUST_ANSWER(val->frdataset.trust))
		{
			*resp = create_validator(
				val, tname, dns_rdatatype_ds, &val->frdataset,
				&val->fsigrdataset, validator_callback_ds);

			return ISC_R_COMPLETE;
		}

		/*
		 * Zones using NSEC3 don't return a NSEC RRset so
		 * we need to use dns_view_findzonecut2 to find
		 * the zone cut.
		 */
		if (result == DNS_R_NXRRSET &&
		    !dns_rdataset_isassociated(&val->frdataset) &&
		    dns_view_bestzonecut(val->view, dns_name(tname), found,
					 NULL, 0, 0, false, false,
					 NULL) == ISC_R_SUCCESS &&
		    dns_name_equal(tname, found))
		{
			*resp = markanswer(val, "seek_ds (2)");
			return ISC_R_COMPLETE;
		}

		if (val->frdataset.trust < dns_trust_secure) {
			/*
			 * This shouldn't happen, since the negative
			 * response should have been validated.  Since
			 * there's no way of validating existing
			 * negative response blobs, give up.
			 */
			validator_log(val, ISC_LOG_WARNING,
				      "can't validate existing "
				      "negative responses (no DS)");
			*resp = DNS_R_NOVALIDSIG;
			return ISC_R_COMPLETE;
		}

		{
			bool crossed = false;
			if (is_insecure_referral(val, dns_name(tname),
						 &val->frdataset, result,
						 "seek_ds", &crossed))
			{
				*resp = markanswer(val, "seek_ds (3)");
				return ISC_R_COMPLETE;
			}
			if (crossed) {
				/*
				 * The NSEC/NSEC3 signer sits above a known
				 * secure delegation, so this insecurity proof
				 * is forged. Stop walking instead of descending
				 * into more attacker-supplied labels.
				 */
				*resp = DNS_R_NOTINSECURE;
				return ISC_R_COMPLETE;
			}
		}

		break;

	case DNS_R_NXDOMAIN:
	case DNS_R_NCACHENXDOMAIN:
		/*
		 * This is not a zone cut. Assuming things are
		 * as expected, continue.
		 */
		if (!dns_rdataset_isassociated(&val->frdataset)) {
			/*
			 * There should be an NSEC here, since we
			 * are still in a secure zone.
			 */
			*resp = DNS_R_NOVALIDNSEC;
			return ISC_R_COMPLETE;
		} else if (DNS_TRUST_PENDING(val->frdataset.trust) ||
			   DNS_TRUST_ANSWER(val->frdataset.trust))
		{
			/*
			 * If we have "trust == answer" then this
			 * namespace has switched from insecure to
			 * should be secure.
			 */
			*resp = create_validator(
				val, tname, dns_rdatatype_ds, &val->frdataset,
				&val->fsigrdataset, validator_callback_ds);

			return ISC_R_COMPLETE;
		} else if (val->frdataset.trust < dns_trust_secure) {
			/*
			 * This shouldn't happen, since the negative
			 * response should have been validated.  Since
			 * there's no way of validating existing
			 * negative response blobs, give up.
			 */
			validator_log(val, ISC_LOG_WARNING,
				      "can't validate existing "
				      "negative responses "
				      "(not a zone cut)");
			*resp = DNS_R_NOVALIDSIG;
			return ISC_R_COMPLETE;
		}

		break;

	case DNS_R_CNAME:
		if (DNS_TRUST_PENDING(val->frdataset.trust) ||
		    DNS_TRUST_ANSWER(val->frdataset.trust))
		{
			*resp = create_validator(
				val, tname, dns_rdatatype_cname,
				&val->frdataset, &val->fsigrdataset,
				validator_callback_cname);

			return ISC_R_COMPLETE;
		}

		break;

	default:
		*resp = result;
		return ISC_R_COMPLETE;
	}

	/*
	 * No definite answer yet; continue walking down labels.
	 */
	return DNS_R_CONTINUE;
}

/*%
 * proveunsecure walks down, label by label, from the closest enclosing
 * trust anchor to the name that is being validated, looking for an
 * endpoint in the chain of trust.  That occurs when we can prove that
 * a DS record does not exist at a delegation point, or that a DS exists
 * at a delegation point but we don't support its algorithm/digest.  If
 * no such endpoint is found, then the response should have been secure.
 *
 * Returns:
 * \li	ISC_R_SUCCESS		val->name is in an unsecure zone
 * \li	DNS_R_WAIT		validation is in progress.
 * \li	DNS_R_NOVALIDSIG
 * \li	DNS_R_NOVALIDNSEC
 * \li	DNS_R_NOTINSECURE
 * \li	DNS_R_BROKENCHAIN
 */
static isc_result_t
proveunsecure(dns_validator_t *val, bool have_ds, bool have_dnskey,
	      bool resume) {
	isc_result_t result;
	char namebuf[DNS_NAME_FORMATSIZE];
	dns_fixedname_t fixedsecroot;
	dns_name_t *secroot = dns_fixedname_initname(&fixedsecroot);
	unsigned int labels;

	INSIST(!(have_ds && have_dnskey));

	/*
	 * We're attempting to prove insecurity.
	 */
	val->attributes |= VALATTR_INSECURITY;

	dns_name_copy(val->name, secroot);

	/*
	 * If this is a response to a DS query, we need to look in
	 * the parent zone for the trust anchor.
	 */
	labels = dns_name_countlabels(secroot);
	if (val->type == dns_rdatatype_ds && labels > 1U) {
		dns_name_getlabelsequence(secroot, 1, labels - 1, secroot);
	}

	result = dns_keytable_finddeepestmatch(val->keytable, secroot, secroot);
	if (result == ISC_R_NOTFOUND) {
		validator_log(val, ISC_LOG_DEBUG(3), "not beneath secure root");
		return markanswer(val, "proveunsecure (1)");
	} else if (result != ISC_R_SUCCESS) {
		return result;
	}

	if (!resume) {
		/*
		 * We are looking for interruptions in the chain of trust.
		 * That can only happen *below* the trust anchor, so we
		 * start looking at the next label down.
		 */
		val->labels = dns_name_countlabels(secroot) + 1;
	} else {
		validator_log(val, ISC_LOG_DEBUG(3), "resuming proveunsecure");

		/*
		 * If we have a DS rdataset and it is secure, check whether
		 * it has a supported algorithm combination.  If not, this is
		 * an insecure delegation as far as this resolver is concerned.
		 */
		if (have_dnskey ||
		    (have_ds && val->frdataset.trust >= dns_trust_secure))
		{
			dns_rdataset_t *dssetp = NULL, *keysetp = NULL;
			dns_name_t *fname = dns_name(&val->fname);
			if (have_dnskey) {
				dssetp = &val->dsrdataset;
				keysetp = &val->frdataset;
			} else {
				dssetp = &val->frdataset;
			}

			if (!have_dnskey && check_ds_private(&val->frdataset)) {
				dns_rdataset_cleanup(&val->dsrdataset);
				dns_rdataset_clone(&val->frdataset,
						   &val->dsrdataset);
				dssetp = &val->dsrdataset;
				dns_rdataset_disassociate(&val->frdataset);
				result = view_find(val, fname,
						   dns_rdatatype_dnskey);
				switch (result) {
				case ISC_R_SUCCESS:
					keysetp = &val->frdataset;
					break;
				case ISC_R_NOTFOUND:
					/*
					 * We don't know anything about the
					 * DNSKEY.  Find it.
					 */
					result = create_dnskey_fetch(val,
								     fname);
					goto out;
				default:
					validator_log(val, ISC_LOG_DEBUG(3),
						      "no DNSKEY found (%s/DS)",
						      namebuf);
					break;
				}
			}
			if (!check_ds_algs(val, fname, dssetp, keysetp)) {
				dns_name_format(fname, namebuf,
						sizeof(namebuf));
				validator_log(
					val, ISC_LOG_DEBUG(3),
					"no supported algorithm/digest (%s/DS)",
					namebuf);
				result = markanswer(val, "proveunsecure (2)");
				goto out;
			}
		}
		val->labels++;
	}

	/*
	 * Walk down through each of the remaining labels in the name,
	 * looking for DS records.
	 */
	while (val->labels <= dns_name_countlabels(val->name)) {
		isc_result_t tresult;

		result = seek_ds(val, &tresult);
		if (result == ISC_R_COMPLETE) {
			result = tresult;
			goto out;
		}

		INSIST(result == DNS_R_CONTINUE);
		val->labels++;
	}

	/* Couldn't complete insecurity proof. */
	validator_log(val, ISC_LOG_DEBUG(3), "insecurity proof failed: %s",
		      isc_result_totext(result));

	if (val->type == dns_rdatatype_dnskey && val->rdataset == NULL) {
		validator_addede(val, DNS_EDE_DNSKEYMISSING, "no DNSKEY found");
	}

	return DNS_R_NOTINSECURE;

out:
	if (result != DNS_R_WAIT) {
		disassociate_rdatasets(val);
	}
	return result;
}

/*%
 * Start the validation process.
 *
 * Attempt to validate the answer based on the category it appears to
 * fall in.
 * \li	1. secure positive answer.
 * \li	2. unsecure positive answer.
 * \li	3. a negative answer (secure or unsecure).
 *
 * Note an answer that appears to be a secure positive answer may actually
 * be an unsecure positive answer.
 */
static isc_result_t
validator_start(void *arg) {
	dns_validator_t *val = (dns_validator_t *)arg;
	isc_result_t result = ISC_R_FAILURE;

	if (CANCELED(val) || CANCELING(val)) {
		CLEANUP(ISC_R_CANCELED);
	}

	validator_log(val, ISC_LOG_DEBUG(3), "starting");

	if (val->rdataset != NULL && val->sigrdataset != NULL) {
		/*
		 * This looks like a simple validation.  We say "looks like"
		 * because it might end up requiring an insecurity proof.
		 */
		validator_log(val, ISC_LOG_DEBUG(3),
			      "attempting positive response validation");

		INSIST(dns_rdataset_isassociated(val->rdataset));
		INSIST(dns_rdataset_isassociated(val->sigrdataset));

		result = selfsigned_dnskey(val);
		switch (result) {
		case ISC_R_QUOTA:
			goto cleanup;
		case ISC_R_SUCCESS:
			result = validate_dnskey(val);
			break;
		case DNS_R_NOKEYMATCH:
			result = validate_answer(val, VALIDATE_ANSWER_START);
			break;
		default:
			UNREACHABLE();
		}
	} else if (val->rdataset != NULL && !NEGATIVE(val->rdataset)) {
		/*
		 * This is either an unsecure subdomain or a response
		 * from a broken server.
		 */
		INSIST(dns_rdataset_isassociated(val->rdataset));
		validator_log(val, ISC_LOG_DEBUG(3),
			      "attempting insecurity proof");

		result = proveunsecure(val, false, false, false);
		if (result == DNS_R_NOTINSECURE) {
			validator_log(val, ISC_LOG_INFO,
				      "got insecure response; "
				      "parent indicates it should be secure");
		}
	} else if (val->rdataset == NULL && val->sigrdataset == NULL) {
		/*
		 * This is a validation of a negative response.
		 */
		validator_log(val, ISC_LOG_DEBUG(3),
			      "attempting negative response validation "
			      "from message");

		if (val->message->rcode == dns_rcode_nxdomain) {
			val->attributes |= VALATTR_NEEDNOQNAME;
			val->attributes |= VALATTR_NEEDNOWILDCARD;
		} else {
			val->attributes |= VALATTR_NEEDNODATA;
		}

		result = validate_nx(val, false);
	} else if (val->rdataset != NULL && NEGATIVE(val->rdataset)) {
		/*
		 * This is a delayed validation of a negative cache entry.
		 */
		validator_log(val, ISC_LOG_DEBUG(3),
			      "attempting negative response validation "
			      "from cache");

		if (NXDOMAIN(val->rdataset)) {
			val->attributes |= VALATTR_NEEDNOQNAME;
			val->attributes |= VALATTR_NEEDNOWILDCARD;
		} else {
			val->attributes |= VALATTR_NEEDNODATA;
		}

		result = validate_nx(val, false);
	} else {
		UNREACHABLE();
	}

cleanup:
	return validate_result(val, result);
}

/*%
 * Loop job that starts a validation: runs the state machine on the loop
 * until it completes or suspends for a fetch, a subvalidation, or an
 * offloaded verification.
 */
static void
validator_start_job(void *arg) {
	dns_validator_t *val = (dns_validator_t *)arg;
	isc_result_t result;

	if (CANCELED(val) || CANCELING(val)) {
		result = ISC_R_CANCELED;
	} else {
		result = validator_start(val);
	}

	validator_done(val, result);
	dns_validator_detach(&val); /* validator_start_job */
}

isc_result_t
dns_validator_create(dns_view_t *view, dns_linkedname_t *name,
		     dns_rdatatype_t type, dns_rdataset_t *rdataset,
		     dns_rdataset_t *sigrdataset, dns_message_t *message,
		     unsigned int options, isc_loop_t *loop,
		     isc_work_done_cb cb, void *arg,
		     isc_counter_t *nvalidations, isc_counter_t *nfails,
		     isc_counter_t *qc, isc_counter_t *gqc, fetchctx_t *parent,
		     dns_edectx_t *edectx, dns_validator_t **validatorp) {
	dns_validator_t *val = NULL;
	dns_keytable_t *kt = NULL;

	REQUIRE(name != NULL);
	REQUIRE(rdataset != NULL ||
		(rdataset == NULL && sigrdataset == NULL && message != NULL));
	REQUIRE(validatorp != NULL && *validatorp == NULL);
	REQUIRE(edectx != NULL);

	RETERR(dns_view_getsecroots(view, &kt));

	val = isc_mem_get(view->mctx, sizeof(*val));
	*val = (dns_validator_t){
		.tid = isc_tid(),
		.rdataset = rdataset,
		.sigrdataset = sigrdataset,
		.name = name,
		.type = type,
		.options = options,
		.keytable = kt,
		.link = ISC_LINK_INITIALIZER,
		.loop = isc_loop_ref(loop),
		.cb = cb,
		.arg = arg,
		.rdata = DNS_RDATA_INIT,
		.cb_edectx = edectx,
		.parent_fetch = parent,
	};

	dns_ede_init(view->mctx, &val->edectx);

	isc_refcount_init(&val->references, 1);
	dns_view_attach(view, &val->view);
	if (message != NULL) {
		dns_message_attach(message, &val->message);
	}

	if (nfails != NULL) {
		isc_counter_attach(nfails, &val->nfails);
	}

	if (nvalidations != NULL) {
		isc_counter_attach(nvalidations, &val->nvalidations);
	}

	if (qc != NULL) {
		isc_counter_attach(qc, &val->qc);
	}
	if (gqc != NULL) {
		isc_counter_attach(gqc, &val->gqc);
	}

	dns_rdataset_init(&val->fdsset);
	dns_rdataset_init(&val->frdataset);
	dns_rdataset_init(&val->fsigrdataset);
	dns_rdataset_init(&val->dsrdataset);
	dns_fixedname_init(&val->wild);
	dns_fixedname_init(&val->wildsigner);
	dns_fixedname_init(&val->nseczone);
	dns_fixedname_init(&val->closest);
	val->start = isc_stdtime_now();
	val->magic = VALIDATOR_MAGIC;

	if ((options & DNS_VALIDATOR_DEFER) == 0) {
		dns_validator_ref(val);
		isc_async_run(val->loop, validator_start_job, val);
	}

	*validatorp = val;

	return ISC_R_SUCCESS;
}

void
dns_validator_send(dns_validator_t *val) {
	REQUIRE(VALID_VALIDATOR(val));
	REQUIRE(val->tid == isc_tid());

	INSIST((val->options & DNS_VALIDATOR_DEFER) != 0);
	val->options &= ~DNS_VALIDATOR_DEFER;

	dns_validator_ref(val);
	isc_async_run(val->loop, validator_start_job, val);
}

static void
validator_cancel_finish(dns_validator_t *val) {
	validator_log(val, ISC_LOG_DEBUG(3), "validator_cancel_finish");

	if (CANCELING(val) && !CANCELED(val)) {
		/*
		 * Canceling a subvalidator can synchronously complete it.  Its
		 * callback can then release every reference keeping the parent
		 * alive, so pin the parent until cancellation has finished.
		 */
		dns_validator_ref(val);
		val->attributes |= VALATTR_CANCELED;
		if (val->fetch.handle != NULL) {
			dns_resolver_cancelfetch(val->fetch.handle);
		}
		if (val->subvalidator.handle != NULL) {
			dns_validator_cancel(val->subvalidator.handle);
		}
		if (!COMPLETE(val)) {
			val->options &= ~DNS_VALIDATOR_DEFER;
			validator_done(val, ISC_R_CANCELED);
		}
		dns_validator_detach(&val);
	}
}

void
dns_validator_cancel(dns_validator_t *val) {
	REQUIRE(VALID_VALIDATOR(val));
	REQUIRE(val->tid == isc_tid());

	validator_log(val, ISC_LOG_DEBUG(3), "dns_validator_cancel");

	atomic_store(&val->canceling, true);

	if (val->offloaded_work.handle == NULL) {
		validator_cancel_finish(val);
	} else {
		/*
		 * Try to drop the offloaded job before its crypto runs.  If it
		 * is still queued, isc_work_cancel() tombstones it so the
		 * worker discards it without running the callback, and we
		 * schedule validate_work_cancel() to unwind the validation on
		 * the loop right away -- reclaiming the pinned response now
		 * instead of waiting for the tombstone to reach the head of the
		 * work queue.  If the job is already running, isc_work_cancel()
		 * returns false and we leave the unwind to
		 * validate_work_done(), which notices the canceling flag and
		 * finishes the cancellation on the loop.
		 */
		if (isc_work_cancel(val->offloaded_work.handle)) {
			val->offloaded_work.handle = NULL;

			dns_validator_ref(val);
			isc_async_run(val->loop, validate_work_cancel, val);
		}
	}
}

static void
destroy_validator(dns_validator_t *val) {
	isc_mem_t *mctx = NULL;

	REQUIRE(val->offloaded_work.handle == NULL);
	REQUIRE(val->offloaded_work.done_cb == NULL);
	REQUIRE(val->fetch.handle == NULL);
	REQUIRE(val->subvalidator.handle == NULL);

	val->magic = 0;
	if (val->key != NULL) {
		dst_key_free(&val->key);
	}
	if (val->keytable != NULL) {
		dns_keytable_detach(&val->keytable);
	}
	disassociate_rdatasets(val);
	dns_rdataset_cleanup(&val->dsrdataset);
	mctx = val->view->mctx;
	if (val->siginfo != NULL) {
		isc_mem_put(mctx, val->siginfo, sizeof(*val->siginfo));
	}
	if (val->message != NULL) {
		dns_message_detach(&val->message);
	}
	if (val->nfails != NULL) {
		isc_counter_detach(&val->nfails);
	}
	if (val->nvalidations != NULL) {
		isc_counter_detach(&val->nvalidations);
	}
	if (val->qc != NULL) {
		isc_counter_detach(&val->qc);
	}
	if (val->gqc != NULL) {
		isc_counter_detach(&val->gqc);
	}

	dns_ede_invalidate(&val->edectx);

	dns_view_detach(&val->view);
	isc_loop_detach(&val->loop);

	isc_mem_put(mctx, val, sizeof(*val));
}

void
dns_validator_shutdown(dns_validator_t *val) {
	REQUIRE(VALID_VALIDATOR(val));
	REQUIRE(COMPLETE(val));
	REQUIRE(val->tid == isc_tid());

	validator_log(val, ISC_LOG_DEBUG(4), "dns_validator_shutdown");

	/*
	 * The validation is now complete and the owner is no longer interested
	 * in any further results. If there are still callback events queued up
	 * which hold a validator reference, they should not be allowed to use
	 * val->name during logging, because the owner may destroy it after this
	 * function is called.
	 */
	val->name = NULL;
}

static void
validator_logv(dns_validator_t *val, isc_logcategory_t category,
	       isc_logmodule_t module, int level, const char *fmt, va_list ap) {
	char msgbuf[2048];
	static const char spaces[] = "        *";
	int depth = val->depth * 2;
	const char *viewname, *sep1, *sep2;

	vsnprintf(msgbuf, sizeof(msgbuf), fmt, ap);

	if ((unsigned int)depth >= sizeof spaces) {
		depth = sizeof spaces - 1;
	}

	/*
	 * Log the view name unless it's:
	 * * "_default/IN" (which means there's only one view
	 *   configured in the server), or
	 * * "_dnsclient/IN" (which means this is being called
	 *   from an application using dns/client.c).
	 */
	if (val->view->rdclass == dns_rdataclass_in &&
	    (strcmp(val->view->name, "_default") == 0 ||
	     strcmp(val->view->name, DNS_CLIENTVIEW_NAME) == 0))
	{
		sep1 = viewname = sep2 = "";
	} else {
		sep1 = "view ";
		viewname = val->view->name;
		sep2 = ": ";
	}

	if (val->name != NULL) {
		char namebuf[DNS_NAME_FORMATSIZE];
		char typebuf[DNS_RDATATYPE_FORMATSIZE];

		dns_name_format(val->name, namebuf, sizeof(namebuf));
		dns_rdatatype_format(val->type, typebuf, sizeof(typebuf));
		isc_log_write(category, module, level,
			      "%s%s%s%.*svalidating %s/%s: %s", sep1, viewname,
			      sep2, depth, spaces, namebuf, typebuf, msgbuf);
	} else {
		isc_log_write(category, module, level,
			      "%s%s%s%.*svalidator @%p: %s", sep1, viewname,
			      sep2, depth, spaces, val, msgbuf);
	}
}

static void
validator_log(void *val, int level, const char *fmt, ...) {
	va_list ap;

	if (!isc_log_wouldlog(level)) {
		return;
	}

	va_start(ap, fmt);

	validator_logv(val, DNS_LOGCATEGORY_DNSSEC, DNS_LOGMODULE_VALIDATOR,
		       level, fmt, ap);
	va_end(ap);
}

static void
validator_logcreate(dns_validator_t *val, dns_name_t *name,
		    dns_rdatatype_t type, const char *caller,
		    const char *operation) {
	char namestr[DNS_NAME_FORMATSIZE];
	char typestr[DNS_RDATATYPE_FORMATSIZE];

	dns_name_format(name, namestr, sizeof(namestr));
	dns_rdatatype_format(type, typestr, sizeof(typestr));
	validator_log(val, ISC_LOG_DEBUG(9), "%s: creating %s for %s %s",
		      caller, operation, namestr, typestr);
}

static void
validator_addede(dns_validator_t *val, uint16_t code, const char *extra) {
	REQUIRE(VALID_VALIDATOR(val));

	char bdata[DNS_NAME_FORMATSIZE + DNS_RDATATYPE_FORMATSIZE +
		   DNS_EDE_EXTRATEXT_LEN];
	isc_buffer_t b;

	isc_buffer_init(&b, bdata, sizeof(bdata));

	if (extra != NULL) {
		isc_buffer_putstr(&b, extra);
	}

	if (val->name != NULL) {
		if (extra != NULL) {
			isc_buffer_putuint8(&b, ' ');
		}
		dns_name_totext(val->name, DNS_NAME_OMITFINALDOT, &b);
		isc_buffer_putuint8(&b, '/');
		dns_rdatatype_totext(val->type, &b);
	}
	isc_buffer_putuint8(&b, '\0');

	dns_ede_add(&val->edectx, code, bdata);
}

static void
validate_extendederror(dns_validator_t *val) {
	dns_validator_t *edeval = val;
	char bdata[DNS_EDE_EXTRATEXT_LEN];
	isc_buffer_t b;

	REQUIRE(VALID_VALIDATOR(edeval));

	isc_buffer_init(&b, bdata, sizeof(bdata));

	while (edeval->parent != NULL) {
		edeval = edeval->parent;
	}

	if (val->unsupported_algorithm != 0) {
		isc_buffer_clear(&b);
		dns_secalg_totext(val->unsupported_algorithm, &b);
		isc_buffer_putuint8(&b, '\0');
		validator_addede(val, DNS_EDE_DNSKEYALG, bdata);
	}

	if (val->unsupported_digest != 0) {
		isc_buffer_clear(&b);
		dns_dsdigest_totext(val->unsupported_digest, &b);
		isc_buffer_putuint8(&b, '\0');
		validator_addede(val, DNS_EDE_DSDIGESTTYPE, bdata);
	}
}

#if DNS_VALIDATOR_TRACE
ISC_REFCOUNT_TRACE_IMPL(dns_validator, destroy_validator);
#else
ISC_REFCOUNT_IMPL(dns_validator, destroy_validator);
#endif
