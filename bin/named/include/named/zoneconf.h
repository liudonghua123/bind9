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

#pragma once

/*! \file */

#include <stdbool.h>

#include <isc/sockaddr.h>
#include <isc/types.h>

#include <dns/ipkeylist.h>
#include <dns/name.h>
#include <dns/zone.h>

#include <isccfg/aclconf.h>
#include <isccfg/cfg.h>

typedef enum {
	zone_check_ignore,
	zone_check_warn,
	zone_check_fail
} zone_check_t;
typedef enum {
	zone_ixfr_no,
	zone_ixfr_yes,
	zone_ixfr_primary,
	zone_ixfr_secondary
} zone_ixfr_t;

typedef struct {
	bool	       present;
	bool	       notify;
	bool	       delay_set, defer_set, source_set, source_v6_set;
	uint32_t       delay, defer;
	isc_sockaddr_t source, source_v6;
} zone_notify_config_t;

typedef struct {
	uint32_t bytes;
	uint32_t minutes;
} zone_transfer_rate_t;

typedef struct {
	isc_result_t		  result;
	bool			  check_integrity;
	bool			  check_sibling;
	bool			  check_svcb;
	bool			  check_wildcard;
	bool			  multi_master;
	bool			  notify_to_soa;
	bool			  nsec3_test_zone;
	bool			  provide_zoneversion;
	bool			  request_expire;
	bool			  request_ixfr;
	bool			  try_tcp_refresh;
	bool			  zero_no_soa_ttl;
	uint32_t		  dnssec_loadkeys_interval;
	uint32_t		  max_records;
	uint32_t		  max_records_per_type;
	uint32_t		  max_refresh_time;
	uint32_t		  max_retry_time;
	uint32_t		  max_transfer_idle_in;
	uint32_t		  max_transfer_idle_out;
	uint32_t		  max_transfer_time_in;
	uint32_t		  max_transfer_time_out;
	uint32_t		  max_types_per_name;
	uint32_t		  min_refresh_time;
	uint32_t		  min_retry_time;
	uint32_t		  notify_defer;
	uint32_t		  notify_delay;
	uint32_t		  request_ixfr_max_diffs;
	uint32_t		  sig_signing_nodes;
	uint32_t		  sig_signing_signatures;
	uint32_t		  sig_signing_type;
	isc_sockaddr_t		  notify_source;
	isc_sockaddr_t		  notify_source_v6;
	isc_sockaddr_t		  parental_source;
	isc_sockaddr_t		  parental_source_v6;
	isc_sockaddr_t		  transfer_source;
	isc_sockaddr_t		  transfer_source_v6;
	zone_check_t		  check_dup_records;
	zone_check_t		  check_mx;
	zone_check_t		  check_mx_cname;
	zone_check_t		  check_ns;
	zone_check_t		  check_spf;
	zone_check_t		  check_srv_cname;
	zone_check_t		  check_names_primary;
	zone_check_t		  check_names_secondary;
	dns_notifytype_t	  notify;
	dns_zonestat_level_t	  zone_statistics;
	dns_updatemethod_t	  serial_update_method;
	int32_t			  max_journal_size;
	uint32_t		  max_ixfr_ratio;
	zone_transfer_rate_t	  min_transfer_rate;
	dns_ttl_t		  max_zone_ttl;
	dns_masterformat_t	  masterfile_format;
	bool			  masterfile_format_set;
	const dns_master_style_t *masterfile_style;
	zone_ixfr_t		  ixfr_from_differences;
	const char		 *dnssec_policy;
	const char		 *key_directory;
	zone_notify_config_t	  notify_cfg[2];
	dns_acl_t		 *acls[6];
	dns_ipkeylist_t		  also_notify;
	unsigned char		  report_channel[DNS_NAME_MAXWIRE];
	unsigned int		  report_channel_length;
	const cfg_obj_t		 *report_channel_source;
	const cfg_obj_t		 *notify_source_config;
} view_zone_defaults_t;

/* Returned defaults own ACLs and destination lists; strings and diagnostic
 * locations are borrowed for the duration of the configuration operation.
 * Check result before use, and clear the defaults even on failure.
 */
view_zone_defaults_t
cfg_zone_defaults(const cfg_obj_t *config, const cfg_obj_t *vconfig,
		  cfg_aclconfctx_t *aclctx);

void
named_zone_defaults_clear(view_zone_defaults_t *defaults);

isc_result_t
named_zone_configure(const cfg_obj_t		*config,
		     const view_zone_defaults_t *defaults,
		     const cfg_obj_t *zconfig, cfg_aclconfctx_t *aclctx,
		     dns_kasplist_t *kasplist, dns_zone_t *zone,
		     dns_zone_t *raw);
/*%<
 * Configure or reconfigure a zone according to the named.conf
 * data.
 *
 * The zone origin is not configured, it is assumed to have been set
 * at zone creation time.
 *
 * Require:
 * \li	'aclctx' to point to an initialized cfg_aclconfctx_t.
 * \li	'kasplist' to be initialized.
 * \li	'zone' to be initialized.
 */

bool
named_zone_reusable(dns_zone_t *zone, const cfg_obj_t *zconfig,
		    const view_zone_defaults_t *defaults,
		    const cfg_obj_t *config, dns_kasplist_t *kasplist);
/*%<
 * If 'zone' can be safely reconfigured according to the configuration
 * data in 'zconfig', return true.  If the configuration data is so
 * different from the current zone state that the zone needs to be destroyed
 * and recreated, return false.
 */

bool
named_zone_inlinesigning(const cfg_obj_t	    *zconfig,
			 const view_zone_defaults_t *defaults,
			 const cfg_obj_t *config, dns_kasplist_t *kasplist);
/*%<
 * Determine if zone uses inline-signing. This is true if inline-signing
 * is set to yes, in the zone clause or in the zone's dnssec-policy clause.
 * By default, dnssec-policy uses inline-signing.
 */

isc_result_t
named_zone_configure_writeable_dlz(dns_dlzdb_t *dlzdatabase, dns_zone_t *zone,
				   dns_rdataclass_t rdclass, dns_name_t *name);
/*%<
 * configure a DLZ zone, setting up the database methods and calling
 * postload to load the origin values
 *
 * Require:
 * \li	'dlzdatabase' to be a valid dlz database
 * \li	'zone' to be initialized.
 * \li	'rdclass' to be a valid rdataclass
 * \li	'name' to be a valid zone origin name
 */

const cfg_obj_t *
named_zone_templateopts(const cfg_obj_t *config, const cfg_obj_t *zoptions);
/*%<
 * If a zone with options `zoptions` specifies a zone template, look
 * the template options and return them. If no such template is found,
 * return NULL.
 */

isc_result_t
named_zone_loadplugins(dns_zone_t *zone, const cfg_obj_t *config,
		       const cfg_obj_t *toptions, const cfg_obj_t *zoptions,
		       cfg_aclconfctx_t *aclctx);
/*%<
 * Load plugins that should run for this specific zone. Take care of cleaning
 * up any pre-existing plugins first, if the zone is re-used.
 *
 * Require:
 * \li	'zone' to be a valid zone
 * \li	'config' to be a valid named.conf configuration tree
 * \li	'zoptions' to be a valid zone configuration tree
 * \li	'toptions' to be NULL or valid template configuration tree
 * \li	'zoptions' to be NULL or a valid zone configuration tree
 * \li  'aclctx' to be NULL (confcheck case only) or a valid acl conf ctx
 */
