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

#include <defaultconfig.h>
#include <inttypes.h>
#include <stdbool.h>

#include <isc/buffer.h>
#include <isc/log.h>
#include <isc/mem.h>
#include <isc/result.h>
#include <isc/stats.h>
#include <isc/string.h>
#include <isc/util.h>

#include <dns/acl.h>
#include <dns/db.h>
#include <dns/fixedname.h>
#include <dns/ipkeylist.h>
#include <dns/journal.h>
#include <dns/kasp.h>
#include <dns/masterdump.h>
#include <dns/name.h>
#include <dns/nsec3.h>
#include <dns/rdata.h>
#include <dns/rdatalist.h>
#include <dns/rdataset.h>
#include <dns/rdatatype.h>
#include <dns/sdlz.h>
#include <dns/ssu.h>
#include <dns/stats.h>
#include <dns/tsig.h>
#include <dns/view.h>
#include <dns/zone.h>
#include <dns/zoneproperties.h>

#include <isccfg/clause.h>

#include <ns/client.h>
#include <ns/hooks.h>

#include <named/config.h>
#include <named/globals.h>
#include <named/log.h>
#include <named/server.h>
#include <named/zoneconf.h>

/* ACLs associated with zone */
typedef enum {
	allow_notify,
	allow_query,
	allow_query_on,
	allow_transfer,
	allow_update,
	allow_update_forwarding
} acl_type_t;

#define ZONE_MAPS_SIZE 3

static zone_check_t
zone_check(const cfg_obj_t *obj) {
	const char *mode = cfg_obj_asstring(obj);
	if (strcasecmp(mode, "fail") == 0) {
		return zone_check_fail;
	}
	if (strcasecmp(mode, "warn") == 0) {
		return zone_check_warn;
	}
	return zone_check_ignore;
}

static dns_notifytype_t
zone_notify(const cfg_obj_t *obj) {
	if (cfg_obj_isboolean(obj)) {
		return cfg_obj_asboolean(obj) ? dns_notifytype_yes
					      : dns_notifytype_no;
	}
	return strcasecmp(cfg_obj_asstring(obj), "explicit") == 0
		       ? dns_notifytype_explicit
		       : dns_notifytype_masteronly;
}

static isc_result_t
zone_notify_configs(const cfg_obj_t *list, zone_notify_config_t configs[2]) {
	configs[0] = (zone_notify_config_t){};
	configs[1] = (zone_notify_config_t){};
	CFG_LIST_FOREACH(list, element) {
		const cfg_obj_t *map = cfg_listelt_value(element);
		const cfg_obj_t *obj = NULL;
		const char *name = cfg_obj_asstring(cfg_map_getname(map));
		isc_textregion_t tr = { .base = UNCONST(name),
					.length = strlen(name) };
		dns_rdatatype_t type;
		RETERR(dns_rdatatype_fromtext(&type, &tr));
		if (type != dns_rdatatype_soa && type != dns_rdatatype_cds) {
			cfg_obj_log(map, ISC_LOG_ERROR,
				    "%s notify type is not supported", name);
			return ISC_R_NOTIMPLEMENTED;
		}
		zone_notify_config_t *entry =
			&configs[type == dns_rdatatype_soa ? 0 : 1];
		*entry = (zone_notify_config_t){ .present = true };
		if (cfg_map_get(map, CFG_CLAUSE_NOTIFY, &obj) == ISC_R_SUCCESS)
		{
			entry->notify = cfg_obj_asboolean(obj);
		}
		obj = NULL;
		if (cfg_map_get(map, CFG_CLAUSE_NOTIFY_DELAY, &obj) ==
		    ISC_R_SUCCESS)
		{
			entry->delay_set = true;
			entry->delay = cfg_obj_asuint32(obj);
		}
		obj = NULL;
		if (cfg_map_get(map, CFG_CLAUSE_NOTIFY_DEFER, &obj) ==
		    ISC_R_SUCCESS)
		{
			entry->defer_set = true;
			entry->defer = cfg_obj_asuint32(obj);
		}
		obj = NULL;
		if (cfg_map_get(map, CFG_CLAUSE_NOTIFY_SOURCE, &obj) ==
		    ISC_R_SUCCESS)
		{
			entry->source_set = true;
			entry->source = *cfg_obj_assockaddr(obj);
		}
		obj = NULL;
		if (cfg_map_get(map, CFG_CLAUSE_NOTIFY_SOURCE_V6, &obj) ==
		    ISC_R_SUCCESS)
		{
			entry->source_v6_set = true;
			entry->source_v6 = *cfg_obj_assockaddr(obj);
		}
	}
	return ISC_R_SUCCESS;
}

static zone_check_t
zone_check_names(const cfg_obj_t *cfg, dns_zonetype_t type,
		 zone_check_t fallback) {
	const cfg_obj_t *obj =
		cfg_map_get_with_default_obj(cfg, CFG_CLAUSE_CHECK_NAMES, NULL);
	if (obj == NULL) {
		return fallback;
	}
	if (!cfg_obj_islist(obj)) {
		return zone_check(obj);
	}
	CFG_LIST_FOREACH(obj, element) {
		const cfg_obj_t *tuple = cfg_listelt_value(element);
		const char *name =
			cfg_obj_asstring(cfg_tuple_get(tuple, "type"));
		if ((type == dns_zone_primary &&
		     (strcasecmp(name, "primary") == 0 ||
		      strcasecmp(name, "master") == 0)) ||
		    (type == dns_zone_secondary &&
		     (strcasecmp(name, "secondary") == 0 ||
		      strcasecmp(name, "slave") == 0)))
		{
			return zone_check(cfg_tuple_get(tuple, "mode"));
		}
	}
	return fallback;
}

static view_zone_defaults_t
zone_options(const cfg_obj_t *cfg1, const cfg_obj_t *cfg2,
	     view_zone_defaults_t defaults) {
	const cfg_obj_t *obj = NULL;
	obj = cfg_map_get2_with_default_obj(cfg1, cfg2,
					    CFG_CLAUSE_CHECK_DUP_RECORDS, NULL);
	if (obj != NULL) {
		defaults.check_dup_records = zone_check(obj);
	}
	obj = cfg_map_get2_with_default_obj(cfg1, cfg2, CFG_CLAUSE_CHECK_MX,
					    NULL);
	if (obj != NULL) {
		defaults.check_mx = zone_check(obj);
	}
	obj = cfg_map_get2_with_default_obj(cfg1, cfg2,
					    CFG_CLAUSE_CHECK_MX_CNAME, NULL);
	if (obj != NULL) {
		defaults.check_mx_cname = zone_check(obj);
	}
	obj = cfg_map_get2_with_default_obj(cfg1, cfg2, CFG_CLAUSE_CHECK_NS,
					    NULL);
	if (obj != NULL) {
		defaults.check_ns = zone_check(obj);
	}
	obj = cfg_map_get2_with_default_obj(cfg1, cfg2, CFG_CLAUSE_CHECK_SPF,
					    NULL);
	if (obj != NULL) {
		defaults.check_spf = zone_check(obj);
	}
	obj = cfg_map_get2_with_default_obj(cfg1, cfg2,
					    CFG_CLAUSE_CHECK_SRV_CNAME, NULL);
	if (obj != NULL) {
		defaults.check_srv_cname = zone_check(obj);
	}
	obj = cfg_map_get2_with_default_obj(cfg1, cfg2, CFG_CLAUSE_NOTIFY,
					    NULL);
	if (obj != NULL) {
		defaults.notify = zone_notify(obj);
		defaults.notify_source_config = obj;
	}
	obj = cfg_map_get2_with_default_obj(cfg1, cfg2,
					    CFG_CLAUSE_MASTERFILE_FORMAT, NULL);
	if (obj != NULL) {
		defaults.masterfile_format_set = true;
		defaults.masterfile_format = strcasecmp(cfg_obj_asstring(obj),
							"text") == 0
						     ? dns_masterformat_text
						     : dns_masterformat_raw;
	}
	obj = cfg_map_get2_with_default_obj(cfg1, cfg2,
					    CFG_CLAUSE_MASTERFILE_STYLE, NULL);
	if (obj != NULL) {
		defaults.masterfile_style = strcasecmp(cfg_obj_asstring(obj),
						       "full") == 0
						    ? &dns_master_style_full
						    : &dns_master_style_default;
	}
	obj = cfg_map_get2_with_default_obj(cfg1, cfg2, CFG_CLAUSE_MAX_ZONE_TTL,
					    NULL);
	if (obj != NULL) {
		defaults.max_zone_ttl = cfg_obj_isduration(obj)
						? cfg_obj_asduration(obj)
						: 0;
	}
	obj = cfg_map_get2_with_default_obj(cfg1, cfg2,
					    CFG_CLAUSE_MAX_IXFR_RATIO, NULL);
	if (obj != NULL) {
		defaults.max_ixfr_ratio = cfg_obj_isstring(obj)
						  ? 0
						  : cfg_obj_aspercentage(obj);
	}
	obj = cfg_map_get2_with_default_obj(cfg1, cfg2,
					    CFG_CLAUSE_MAX_JOURNAL_SIZE, NULL);
	if (obj != NULL) {
		if (cfg_obj_isstring(obj)) {
			defaults.max_journal_size =
				strcasecmp(cfg_obj_asstring(obj),
					   "unlimited") == 0
					? DNS_JOURNAL_SIZE_MAX
					: -1;
		} else {
			defaults.max_journal_size =
				(uint32_t)cfg_obj_asuint64(obj);
		}
	}
	obj = cfg_map_get2_with_default_obj(
		cfg1, cfg2, CFG_CLAUSE_MIN_TRANSFER_RATE_IN, NULL);
	if (obj != NULL) {
		defaults.min_transfer_bytes =
			cfg_obj_asuint32(cfg_tuple_get(obj, "traffic_bytes"));
		defaults.min_transfer_minutes =
			cfg_obj_asuint32(cfg_tuple_get(obj, "time_minutes"));
	}
	obj = cfg_map_get2_with_default_obj(cfg1, cfg2,
					    CFG_CLAUSE_ZONE_STATISTICS, NULL);
	if (obj != NULL) {
		if (cfg_obj_isboolean(obj)) {
			defaults.zone_statistics = cfg_obj_asboolean(obj)
							   ? dns_zonestat_full
							   : dns_zonestat_none;
		} else {
			const char *str = cfg_obj_asstring(obj);
			defaults.zone_statistics =
				strcasecmp(str, "full") == 0 ? dns_zonestat_full
				: strcasecmp(str, "terse") == 0
					? dns_zonestat_terse
					: dns_zonestat_none;
		}
	}
	obj = cfg_map_get2_with_default_obj(
		cfg1, cfg2, CFG_CLAUSE_SERIAL_UPDATE_METHOD, NULL);
	if (obj != NULL) {
		const char *str = cfg_obj_asstring(obj);
		defaults.serial_update_method =
			strcasecmp(str, "unixtime") == 0
				? dns_updatemethod_unixtime
			: strcasecmp(str, "date") == 0
				? dns_updatemethod_date
				: dns_updatemethod_increment;
	}
	obj = cfg_map_get2_with_default_obj(
		cfg1, cfg2, CFG_CLAUSE_IXFR_FROM_DIFFERENCES, NULL);
	if (obj != NULL) {
		if (cfg_obj_isboolean(obj)) {
			defaults.ixfr_from_differences = cfg_obj_asboolean(obj)
								 ? zone_ixfr_yes
								 : zone_ixfr_no;
		} else {
			const char *str = cfg_obj_asstring(obj);
			defaults.ixfr_from_differences =
				(strcasecmp(str, "primary") == 0 ||
				 strcasecmp(str, "master") == 0)
					? zone_ixfr_primary
					: zone_ixfr_secondary;
		}
	}
	obj = cfg_map_get2_with_default_obj(
		cfg1, cfg2, CFG_CLAUSE_SEND_REPORT_CHANNEL, NULL);
	if (obj != NULL) {
		dns_fixedname_t fixed;
		dns_name_t *name = dns_fixedname_initname(&fixed);
		defaults.result = dns_name_fromstring(
			name, cfg_obj_asstring(obj), dns_rootname, 0, NULL);
		if (defaults.result != ISC_R_SUCCESS) {
			return defaults;
		}
		defaults.report_channel_length = name->length;
		memmove(defaults.report_channel, name->ndata, name->length);
		defaults.report_channel_source = obj;
	}
	obj = cfg_map_get2_with_default_obj(cfg1, cfg2, CFG_CLAUSE_NOTIFY_CFG,
					    NULL);
	if (obj != NULL) {
		defaults.result = zone_notify_configs(obj, defaults.notify_cfg);
		if (defaults.result != ISC_R_SUCCESS) {
			return defaults;
		}
	}
	view_zone_defaults_t values = {
		.result = defaults.result,
		.check_integrity = cfg_map_get2_with_default_bool(
			cfg1, cfg2, CFG_CLAUSE_CHECK_INTEGRITY,
			defaults.check_integrity),
		.check_sibling = cfg_map_get2_with_default_bool(
			cfg1, cfg2, CFG_CLAUSE_CHECK_SIBLING,
			defaults.check_sibling),
		.check_svcb = cfg_map_get2_with_default_bool(
			cfg1, cfg2, CFG_CLAUSE_CHECK_SVCB, defaults.check_svcb),
		.check_wildcard = cfg_map_get2_with_default_bool(
			cfg1, cfg2, CFG_CLAUSE_CHECK_WILDCARD,
			defaults.check_wildcard),
		.multi_master = cfg_map_get2_with_default_bool(
			cfg1, cfg2, CFG_CLAUSE_MULTI_MASTER,
			defaults.multi_master),
		.notify_to_soa = cfg_map_get2_with_default_bool(
			cfg1, cfg2, CFG_CLAUSE_NOTIFY_TO_SOA,
			defaults.notify_to_soa),
		.nsec3_test_zone = cfg_map_get2_with_default_bool(
			cfg1, cfg2, CFG_CLAUSE_NSEC3_TEST_ZONE,
			defaults.nsec3_test_zone),
		.provide_zoneversion = cfg_map_get2_with_default_bool(
			cfg1, cfg2, CFG_CLAUSE_PROVIDE_ZONEVERSION,
			defaults.provide_zoneversion),
		.request_expire = cfg_map_get2_with_default_bool(
			cfg1, cfg2, CFG_CLAUSE_REQUEST_EXPIRE,
			defaults.request_expire),
		.request_ixfr = cfg_map_get2_with_default_bool(
			cfg1, cfg2, CFG_CLAUSE_REQUEST_IXFR,
			defaults.request_ixfr),
		.try_tcp_refresh = cfg_map_get2_with_default_bool(
			cfg1, cfg2, CFG_CLAUSE_TRY_TCP_REFRESH,
			defaults.try_tcp_refresh),
		.zero_no_soa_ttl = cfg_map_get2_with_default_bool(
			cfg1, cfg2, CFG_CLAUSE_ZERO_NO_SOA_TTL,
			defaults.zero_no_soa_ttl),
		.dnssec_loadkeys_interval = cfg_map_get2_with_default_u32(
			cfg1, cfg2, CFG_CLAUSE_DNSSEC_LOADKEYS_INTERVAL,
			defaults.dnssec_loadkeys_interval),
		.max_records = cfg_map_get2_with_default_u32(
			cfg1, cfg2, CFG_CLAUSE_MAX_RECORDS,
			defaults.max_records),
		.max_records_per_type = cfg_map_get2_with_default_u32(
			cfg1, cfg2, CFG_CLAUSE_MAX_RECORDS_PER_TYPE,
			defaults.max_records_per_type),
		.max_refresh_time = cfg_map_get2_with_default_u32(
			cfg1, cfg2, CFG_CLAUSE_MAX_REFRESH_TIME,
			defaults.max_refresh_time),
		.max_retry_time = cfg_map_get2_with_default_u32(
			cfg1, cfg2, CFG_CLAUSE_MAX_RETRY_TIME,
			defaults.max_retry_time),
		.max_transfer_idle_in = cfg_map_get2_with_default_u32(
			cfg1, cfg2, CFG_CLAUSE_MAX_TRANSFER_IDLE_IN,
			defaults.max_transfer_idle_in),
		.max_transfer_idle_out = cfg_map_get2_with_default_u32(
			cfg1, cfg2, CFG_CLAUSE_MAX_TRANSFER_IDLE_OUT,
			defaults.max_transfer_idle_out),
		.max_transfer_time_in = cfg_map_get2_with_default_u32(
			cfg1, cfg2, CFG_CLAUSE_MAX_TRANSFER_TIME_IN,
			defaults.max_transfer_time_in),
		.max_transfer_time_out = cfg_map_get2_with_default_u32(
			cfg1, cfg2, CFG_CLAUSE_MAX_TRANSFER_TIME_OUT,
			defaults.max_transfer_time_out),
		.max_types_per_name = cfg_map_get2_with_default_u32(
			cfg1, cfg2, CFG_CLAUSE_MAX_TYPES_PER_NAME,
			defaults.max_types_per_name),
		.min_refresh_time = cfg_map_get2_with_default_u32(
			cfg1, cfg2, CFG_CLAUSE_MIN_REFRESH_TIME,
			defaults.min_refresh_time),
		.min_retry_time = cfg_map_get2_with_default_u32(
			cfg1, cfg2, CFG_CLAUSE_MIN_RETRY_TIME,
			defaults.min_retry_time),
		.notify_defer = cfg_map_get2_with_default_u32(
			cfg1, cfg2, CFG_CLAUSE_NOTIFY_DEFER,
			defaults.notify_defer),
		.notify_delay = cfg_map_get2_with_default_u32(
			cfg1, cfg2, CFG_CLAUSE_NOTIFY_DELAY,
			defaults.notify_delay),
		.request_ixfr_max_diffs = cfg_map_get2_with_default_u32(
			cfg1, cfg2, CFG_CLAUSE_REQUEST_IXFR_MAX_DIFFS,
			defaults.request_ixfr_max_diffs),
		.sig_signing_nodes = cfg_map_get2_with_default_u32(
			cfg1, cfg2, CFG_CLAUSE_SIG_SIGNING_NODES,
			defaults.sig_signing_nodes),
		.sig_signing_signatures = cfg_map_get2_with_default_u32(
			cfg1, cfg2, CFG_CLAUSE_SIG_SIGNING_SIGNATURES,
			defaults.sig_signing_signatures),
		.sig_signing_type = cfg_map_get2_with_default_u32(
			cfg1, cfg2, CFG_CLAUSE_SIG_SIGNING_TYPE,
			defaults.sig_signing_type),
		.notify_source = cfg_map_get2_with_default_sockaddr(
			cfg1, cfg2, CFG_CLAUSE_NOTIFY_SOURCE,
			defaults.notify_source),
		.notify_source_v6 = cfg_map_get2_with_default_sockaddr(
			cfg1, cfg2, CFG_CLAUSE_NOTIFY_SOURCE_V6,
			defaults.notify_source_v6),
		.parental_source = cfg_map_get2_with_default_sockaddr(
			cfg1, cfg2, CFG_CLAUSE_PARENTAL_SOURCE,
			defaults.parental_source),
		.parental_source_v6 = cfg_map_get2_with_default_sockaddr(
			cfg1, cfg2, CFG_CLAUSE_PARENTAL_SOURCE_V6,
			defaults.parental_source_v6),
		.transfer_source = cfg_map_get2_with_default_sockaddr(
			cfg1, cfg2, CFG_CLAUSE_TRANSFER_SOURCE,
			defaults.transfer_source),
		.transfer_source_v6 = cfg_map_get2_with_default_sockaddr(
			cfg1, cfg2, CFG_CLAUSE_TRANSFER_SOURCE_V6,
			defaults.transfer_source_v6),
		.check_dup_records = defaults.check_dup_records,
		.check_mx = defaults.check_mx,
		.check_mx_cname = defaults.check_mx_cname,
		.check_ns = defaults.check_ns,
		.check_spf = defaults.check_spf,
		.check_srv_cname = defaults.check_srv_cname,
		/* Each zone type inherits independently when a list omits it.
		 */
		.check_names_primary = zone_check_names(
			cfg1, dns_zone_primary,
			zone_check_names(cfg2, dns_zone_primary,
					 defaults.check_names_primary)),
		.check_names_secondary = zone_check_names(
			cfg1, dns_zone_secondary,
			zone_check_names(cfg2, dns_zone_secondary,
					 defaults.check_names_secondary)),
		.notify = defaults.notify,
		.zone_statistics = defaults.zone_statistics,
		.serial_update_method = defaults.serial_update_method,
		.max_journal_size = defaults.max_journal_size,
		.max_ixfr_ratio = defaults.max_ixfr_ratio,
		.min_transfer_bytes = defaults.min_transfer_bytes,
		.min_transfer_minutes = defaults.min_transfer_minutes,
		.max_zone_ttl = defaults.max_zone_ttl,
		.masterfile_format = defaults.masterfile_format,
		.masterfile_format_set = defaults.masterfile_format_set,
		.masterfile_style = defaults.masterfile_style,
		.ixfr_from_differences = defaults.ixfr_from_differences,
		.dnssec_policy = cfg_map_get2_with_default_string(
			cfg1, cfg2, CFG_CLAUSE_DNSSEC_POLICY,
			defaults.dnssec_policy),
		.key_directory = cfg_map_get2_with_default_string(
			cfg1, cfg2, CFG_CLAUSE_KEY_DIRECTORY,
			defaults.key_directory),
		.notify_cfg = { defaults.notify_cfg[0],
				defaults.notify_cfg[1] },
		.acls = { defaults.acls[0], defaults.acls[1], defaults.acls[2],
			  defaults.acls[3], defaults.acls[4],
			  defaults.acls[5] },
		.also_notify = defaults.also_notify,
		.report_channel_length = defaults.report_channel_length,
		.report_channel_source = defaults.report_channel_source,
		.notify_source_config = defaults.notify_source_config,
	};
	memmove(values.report_channel, defaults.report_channel,
		sizeof(values.report_channel));
	return values;
}

view_zone_defaults_t
cfg_zone_defaults(const cfg_obj_t *config, const cfg_obj_t *vconfig,
		  cfg_aclconfctx_t *aclctx) {
	const cfg_obj_t *options =
		cfg_map_get_with_default_obj(config, CFG_CLAUSE_OPTIONS, NULL);
	const cfg_obj_t *voptions = vconfig != NULL
					    ? cfg_tuple_get(vconfig, "options")
					    : NULL;
	const cfg_obj_t *obj = NULL;
	view_zone_defaults_t defaults = {
		.result = ISC_R_SUCCESS,
		.masterfile_style = &dns_master_style_default,
	};
	defaults = zone_options(voptions, options, defaults);
	if (defaults.result != ISC_R_SUCCESS) {
		return defaults;
	}
	static const enum cfg_clause aclnames[] = {
		CFG_CLAUSE_ALLOW_NOTIFY,   CFG_CLAUSE_ALLOW_QUERY,
		CFG_CLAUSE_ALLOW_QUERY_ON, CFG_CLAUSE_ALLOW_TRANSFER,
		CFG_CLAUSE_ALLOW_UPDATE,   CFG_CLAUSE_ALLOW_UPDATE_FORWARDING,
	};
	for (size_t i = 0; i < ARRAY_SIZE(aclnames); i++) {
		obj = cfg_map_get2_with_default_obj(voptions, options,
						    aclnames[i], NULL);
		if (obj == NULL) {
			continue;
		}
		defaults.result = cfg_acl_fromconfig(
			obj, config, aclctx, isc_g_mctx, 0, &defaults.acls[i]);
		if (defaults.result != ISC_R_SUCCESS) {
			return defaults;
		}
	}
	obj = cfg_map_get2_with_default_obj(voptions, options,
					    CFG_CLAUSE_ALSO_NOTIFY, NULL);
	if (obj != NULL) {
		defaults.result = named_config_getipandkeylist(
			config, obj, isc_g_mctx, &defaults.also_notify);
	}
	return defaults;
}

void
named_zone_defaults_clear(view_zone_defaults_t *defaults) {
	for (size_t i = 0; i < ARRAY_SIZE(defaults->acls); i++) {
		if (defaults->acls[i] != NULL) {
			dns_acl_detach(&defaults->acls[i]);
		}
	}
	dns_ipkeylist_clear(isc_g_mctx, &defaults->also_notify);
}

/*%
 * Convenience function for configuring a single zone ACL.
 */
static isc_result_t
configure_zone_acl(const cfg_obj_t *zconfig,
		   const view_zone_defaults_t *defaults,
		   const cfg_obj_t *config, acl_type_t acltype,
		   cfg_aclconfctx_t *aclctx, dns_zone_t *zone,
		   void (*setzacl)(dns_zone_t *, dns_acl_t *),
		   void (*clearzacl)(dns_zone_t *)) {
	static const enum cfg_clause aclnames[] = {
		CFG_CLAUSE_ALLOW_NOTIFY,   CFG_CLAUSE_ALLOW_QUERY,
		CFG_CLAUSE_ALLOW_QUERY_ON, CFG_CLAUSE_ALLOW_TRANSFER,
		CFG_CLAUSE_ALLOW_UPDATE,   CFG_CLAUSE_ALLOW_UPDATE_FORWARDING,
	};
	const cfg_obj_t *zoptions = cfg_tuple_get(zconfig, "options");
	const cfg_obj_t *toptions = named_zone_templateopts(config, zoptions);
	const cfg_obj_t *obj = NULL;
	dns_acl_t *acl = NULL;
	(void)named_config_findopt(zoptions, toptions, aclnames[acltype], &obj);
	if (obj != NULL) {
		RETERR(cfg_acl_fromconfig(obj, config, aclctx, isc_g_mctx, 0,
					  &acl));
		setzacl(zone, acl);
		dns_acl_detach(&acl);
	} else if (defaults->acls[acltype] != NULL) {
		setzacl(zone, defaults->acls[acltype]);
	} else {
		clearzacl(zone);
	}
	return ISC_R_SUCCESS;
}

static isc_result_t
configure_zone_ssutable(const cfg_obj_t *zconfig, const cfg_obj_t *tconfig,
			dns_zone_t *zone, const char *zname) {
	const cfg_obj_t *updatepolicy = NULL;
	dns_ssutable_t *table = NULL;
	isc_mem_t *mctx = dns_zone_getmctx(zone);
	bool autoddns = false;
	isc_result_t result = ISC_R_SUCCESS;
	char debug[1024];
	isc_buffer_t dbuf;

	isc_buffer_init(&dbuf, debug, sizeof(debug));
	isc_buffer_setmctx(&dbuf, mctx);

	(void)named_config_findopt(zconfig, tconfig, CFG_CLAUSE_UPDATE_POLICY,
				   &updatepolicy);
	if (updatepolicy == NULL) {
		dns_zone_setssutable(zone, NULL);
		return ISC_R_SUCCESS;
	}

	if (cfg_obj_isstring(updatepolicy) &&
	    strcmp("local", cfg_obj_asstring(updatepolicy)) == 0)
	{
		autoddns = true;
		updatepolicy = NULL;
	}

	dns_ssutable_create(mctx, &table);

	CFG_LIST_FOREACH(updatepolicy, element) {
		const cfg_obj_t *stmt = cfg_listelt_value(element);
		const cfg_obj_t *mode = cfg_tuple_get(stmt, "mode");
		const cfg_obj_t *identity = cfg_tuple_get(stmt, "identity");
		const cfg_obj_t *matchtype = cfg_tuple_get(stmt, "matchtype");
		const cfg_obj_t *dname = cfg_tuple_get(stmt, "name");
		const cfg_obj_t *typelist = cfg_tuple_get(stmt, "types");
		const char *str;
		bool grant = false;
		bool usezone = false;
		dns_ssumatchtype_t mtype = dns_ssumatchtype_name;
		dns_fixedname_t fname, fident;
		isc_buffer_t b;
		dns_ssuruletype_t *types;
		unsigned int i, n;
		char namebuf[DNS_NAME_FORMATSIZE];

		isc_buffer_clear(&dbuf);
		str = cfg_obj_asstring(mode);
		if (strcasecmp(str, "grant") == 0) {
			grant = true;
		} else if (strcasecmp(str, "deny") == 0) {
			grant = false;
		} else {
			UNREACHABLE();
		}
		isc_buffer_putstr(&dbuf, str);

		dns_fixedname_init(&fident);
		str = cfg_obj_asstring(identity);
		isc_buffer_constinit(&b, str, strlen(str));
		isc_buffer_add(&b, strlen(str));
		result = dns_name_fromtext(dns_name(&fident), &b, dns_rootname,
					   0);
		if (result != ISC_R_SUCCESS) {
			cfg_obj_log(identity, ISC_LOG_ERROR,
				    "'%s' is not a valid name", str);
			goto cleanup;
		}
		dns_name_format(&fident, namebuf, sizeof(namebuf));
		isc_buffer_putstr(&dbuf, " ");
		isc_buffer_putstr(&dbuf, namebuf);

		str = cfg_obj_asstring(matchtype);
		CHECK(dns_ssu_mtypefromstring(str, &mtype));
		if (mtype == dns_ssumatchtype_subdomain &&
		    strcasecmp(str, "zonesub") == 0)
		{
			usezone = true;
		}
		isc_buffer_putstr(&dbuf, " ");
		isc_buffer_putstr(&dbuf, str);

		dns_fixedname_init(&fname);
		if (usezone) {
			dns_name_copy(dns_zone_getorigin(zone),
				      dns_name(&fname));
		} else {
			str = cfg_obj_asstring(dname);
			isc_buffer_constinit(&b, str, strlen(str));
			isc_buffer_add(&b, strlen(str));
			result = dns_name_fromtext(dns_name(&fname), &b,
						   dns_rootname, 0);
			if (result != ISC_R_SUCCESS) {
				cfg_obj_log(identity, ISC_LOG_ERROR,
					    "'%s' is not a valid name", str);
				goto cleanup;
			}
			dns_name_format(&fname, namebuf, sizeof(namebuf));
			isc_buffer_putstr(&dbuf, " ");
			isc_buffer_putstr(&dbuf, namebuf);
		}

		n = named_config_listcount(typelist);
		if (n == 0) {
			types = NULL;
		} else {
			types = isc_mem_cget(mctx, n, sizeof(*types));
		}

		i = 0;
		CFG_LIST_FOREACH(typelist, element2) {
			const cfg_obj_t *typeobj;
			const char *bracket;
			isc_textregion_t r;
			unsigned long max = 0;

			INSIST(i < n);

			typeobj = cfg_listelt_value(element2);
			str = cfg_obj_asstring(typeobj);
			r.base = UNCONST(str);
			isc_buffer_putstr(&dbuf, " ");
			isc_buffer_putstr(&dbuf, str);

			bracket = strchr(str, '(' /*)*/);
			if (bracket != NULL) {
				char *end = NULL;
				r.length = bracket - str;
				max = strtoul(bracket + 1, &end, 10);
				if (max > 0xffff || end[0] != /*(*/ ')' ||
				    end[1] != 0)
				{
					cfg_obj_log(identity, ISC_LOG_ERROR,
						    "'%s' is not a valid count",
						    bracket);
					isc_mem_cput(mctx, types, n,
						     sizeof(*types));
					goto cleanup;
				}
			} else {
				r.length = strlen(str);
			}
			types[i].max = max;

			result = dns_rdatatype_fromtext(&types[i++].type, &r);
			if (result != ISC_R_SUCCESS) {
				cfg_obj_log(identity, ISC_LOG_ERROR,
					    "'%.*s' is not a valid type",
					    (int)r.length, str);
				isc_mem_cput(mctx, types, n, sizeof(*types));
				goto cleanup;
			}
		}
		INSIST(i == n);

		isc_buffer_putuint8(&dbuf, '\0');
		dns_ssutable_addrule(table, grant, dns_name(&fident), mtype,
				     dns_name(&fname), n, types,
				     isc_buffer_base(&dbuf));
		if (types != NULL) {
			isc_mem_cput(mctx, types, n, sizeof(*types));
		}
	}

	/*
	 * If "update-policy local;" and a session key exists,
	 * then use the default policy, which is equivalent to:
	 * update-policy { grant <session-keyname> zonesub any; };
	 */
	if (autoddns) {
		dns_ssuruletype_t any = { dns_rdatatype_any, 0 };

		if (named_g_server->session_keyname == NULL) {
			isc_log_write(NAMED_LOGCATEGORY_GENERAL,
				      NAMED_LOGMODULE_SERVER, ISC_LOG_ERROR,
				      "failed to enable auto DDNS policy "
				      "for zone %s: session key not found",
				      zname);
			CLEANUP(ISC_R_NOTFOUND);
		}

		dns_ssutable_addrule(
			table, true, named_g_server->session_keyname,
			dns_ssumatchtype_local, dns_zone_getorigin(zone), 1,
			&any, "local");
	}

	dns_zone_setssutable(zone, table);

cleanup:
	isc_buffer_clearmctx(&dbuf);
	dns_ssutable_detach(&table);
	return result;
}

/*
 * This is the TTL used for internally generated RRsets for static-stub zones.
 * The value doesn't matter because the mapping is static, but needs to be
 * defined for the sake of implementation.
 */
#define STATICSTUB_SERVER_TTL 86400

/*%
 * Configure an apex NS with glues for a static-stub zone.
 * For example, for the zone named "example.com", the following RRs will be
 * added to the zone DB:
 * example.com. NS example.com.
 * example.com. A 192.0.2.1
 * example.com. AAAA 2001:db8::1
 */
static isc_result_t
configure_staticstub_serveraddrs(const cfg_obj_t *zconfig, dns_zone_t *zone,
				 dns_rdatalist_t *rdatalist_ns,
				 dns_rdatalist_t *rdatalist_a,
				 dns_rdatalist_t *rdatalist_aaaa) {
	isc_mem_t *mctx = dns_zone_getmctx(zone);
	isc_region_t region, sregion;
	dns_rdata_t *rdata = NULL;
	isc_result_t result = ISC_R_SUCCESS;

	CFG_LIST_FOREACH(zconfig, element) {
		const isc_sockaddr_t *sa;
		isc_netaddr_t na;
		const cfg_obj_t *address = cfg_listelt_value(element);
		dns_rdatalist_t *rdatalist;

		sa = cfg_obj_assockaddr(address);
		if (isc_sockaddr_getport(sa) != 0) {
			cfg_obj_log(zconfig, ISC_LOG_ERROR,
				    "port is not configurable for "
				    "static stub server-addresses");
			return ISC_R_FAILURE;
		}
		isc_netaddr_fromsockaddr(&na, sa);
		if (isc_netaddr_getzone(&na) != 0) {
			cfg_obj_log(zconfig, ISC_LOG_ERROR,
				    "scoped address is not allowed "
				    "for static stub "
				    "server-addresses");
			return ISC_R_FAILURE;
		}

		switch (na.family) {
		case AF_INET:
			region.length = sizeof(na.type.in);
			rdatalist = rdatalist_a;
			break;
		default:
			INSIST(na.family == AF_INET6);
			region.length = sizeof(na.type.in6);
			rdatalist = rdatalist_aaaa;
			break;
		}

		rdata = isc_mem_get(mctx, sizeof(*rdata) + region.length);
		region.base = (unsigned char *)(rdata + 1);
		memmove(region.base, &na.type, region.length);
		dns_rdata_init(rdata);
		dns_rdata_fromregion(rdata, dns_zone_getclass(zone),
				     rdatalist->type, &region);
		ISC_LIST_APPEND(rdatalist->rdata, rdata, link);
	}

	/*
	 * If no address is specified (unlikely in this context, but possible),
	 * there's nothing to do anymore.
	 */
	if (ISC_LIST_EMPTY(rdatalist_a->rdata) &&
	    ISC_LIST_EMPTY(rdatalist_aaaa->rdata))
	{
		return ISC_R_SUCCESS;
	}

	/* Add to the list an apex NS with the ns name being the origin name */
	dns_name_toregion(dns_zone_getorigin(zone), &sregion);
	rdata = isc_mem_get(mctx, sizeof(*rdata) + sregion.length);
	region.length = sregion.length;
	region.base = (unsigned char *)(rdata + 1);
	memmove(region.base, sregion.base, region.length);
	dns_rdata_init(rdata);
	dns_rdata_fromregion(rdata, dns_zone_getclass(zone), dns_rdatatype_ns,
			     &region);
	ISC_LIST_APPEND(rdatalist_ns->rdata, rdata, link);

	return result;
}

/*%
 * Configure an apex NS with an out-of-zone NS names for a static-stub zone.
 * For example, for the zone named "example.com", something like the following
 * RRs will be added to the zone DB:
 * example.com. NS ns.example.net.
 */
static isc_result_t
configure_staticstub_servernames(const cfg_obj_t *zconfig, dns_zone_t *zone,
				 dns_rdatalist_t *rdatalist,
				 const char *zname) {
	isc_mem_t *mctx = dns_zone_getmctx(zone);
	dns_rdata_t *rdata = NULL;
	isc_region_t sregion, region;
	isc_result_t result = ISC_R_SUCCESS;

	CFG_LIST_FOREACH(zconfig, element) {
		const cfg_obj_t *obj = NULL;
		const char *str = NULL;
		dns_fixedname_t fixed_name;
		dns_name_t *nsname = NULL;
		isc_buffer_t b;

		obj = cfg_listelt_value(element);
		str = cfg_obj_asstring(obj);

		nsname = dns_fixedname_initname(&fixed_name);

		isc_buffer_constinit(&b, str, strlen(str));
		isc_buffer_add(&b, strlen(str));
		result = dns_name_fromtext(nsname, &b, dns_rootname, 0);
		if (result != ISC_R_SUCCESS) {
			cfg_obj_log(zconfig, ISC_LOG_ERROR,
				    "server-name '%s' is not a valid "
				    "name",
				    str);
			return result;
		}
		if (dns_name_issubdomain(nsname, dns_zone_getorigin(zone))) {
			cfg_obj_log(zconfig, ISC_LOG_ERROR,
				    "server-name '%s' must not be a "
				    "subdomain of zone name '%s'",
				    str, zname);
			return ISC_R_FAILURE;
		}

		dns_name_toregion(nsname, &sregion);
		rdata = isc_mem_get(mctx, sizeof(*rdata) + sregion.length);
		region.length = sregion.length;
		region.base = (unsigned char *)(rdata + 1);
		memmove(region.base, sregion.base, region.length);
		dns_rdata_init(rdata);
		dns_rdata_fromregion(rdata, dns_zone_getclass(zone),
				     dns_rdatatype_ns, &region);
		ISC_LIST_APPEND(rdatalist->rdata, rdata, link);
	}

	return result;
}

/*%
 * Configure static-stub zone.
 */
static isc_result_t
configure_staticstub(const cfg_obj_t *zconfig, const cfg_obj_t *tconfig,
		     dns_zone_t *zone, const char *zname, const char *dbtype) {
	int i = 0;
	const cfg_obj_t *obj;
	isc_mem_t *mctx = dns_zone_getmctx(zone);
	dns_db_t *db = NULL;
	dns_dbversion_t *dbversion = NULL;
	dns_dbnode_t *apexnode = NULL;
	dns_name_t apexname;
	isc_result_t result;
	dns_rdataset_t rdataset;
	dns_rdatalist_t rdatalist_ns, rdatalist_a, rdatalist_aaaa;
	dns_rdatalist_t *rdatalists[] = { &rdatalist_ns, &rdatalist_a,
					  &rdatalist_aaaa, NULL };
	isc_region_t region;

	/* Create the DB beforehand */
	RETERR(dns_db_create(mctx, dbtype, dns_zone_getorigin(zone),
			     dns_dbtype_stub, dns_zone_getclass(zone), 0, NULL,
			     &db));

	dns_rdataset_init(&rdataset);

	dns_rdatalist_init(&rdatalist_ns);
	rdatalist_ns.rdclass = dns_zone_getclass(zone);
	rdatalist_ns.type = dns_rdatatype_ns;
	rdatalist_ns.ttl = STATICSTUB_SERVER_TTL;

	dns_rdatalist_init(&rdatalist_a);
	rdatalist_a.rdclass = dns_zone_getclass(zone);
	rdatalist_a.type = dns_rdatatype_a;
	rdatalist_a.ttl = STATICSTUB_SERVER_TTL;

	dns_rdatalist_init(&rdatalist_aaaa);
	rdatalist_aaaa.rdclass = dns_zone_getclass(zone);
	rdatalist_aaaa.type = dns_rdatatype_aaaa;
	rdatalist_aaaa.ttl = STATICSTUB_SERVER_TTL;

	/* Prepare zone RRs from the configuration */
	obj = NULL;
	(void)named_config_findopt(zconfig, tconfig,
				   CFG_CLAUSE_SERVER_ADDRESSES, &obj);
	if (obj != NULL) {
		CHECK(configure_staticstub_serveraddrs(obj, zone, &rdatalist_ns,
						       &rdatalist_a,
						       &rdatalist_aaaa));
	}

	obj = NULL;
	(void)named_config_findopt(zconfig, tconfig, CFG_CLAUSE_SERVER_NAMES,
				   &obj);
	if (obj != NULL) {
		CHECK(configure_staticstub_servernames(obj, zone, &rdatalist_ns,
						       zname));
	}

	/*
	 * Sanity check: there should be at least one NS RR at the zone apex
	 * to trigger delegation.
	 */
	if (ISC_LIST_EMPTY(rdatalist_ns.rdata)) {
		isc_log_write(NAMED_LOGCATEGORY_GENERAL, NAMED_LOGMODULE_SERVER,
			      ISC_LOG_ERROR,
			      "No NS record is configured for a "
			      "static-stub zone '%s'",
			      zname);
		CLEANUP(ISC_R_FAILURE);
	}

	/*
	 * Now add NS and glue A/AAAA RRsets to the zone DB.
	 * First open a new version for the add operation and get a pointer
	 * to the apex node (all RRs are of the apex name).
	 */
	CHECK(dns_db_newversion(db, &dbversion));

	dns_name_init(&apexname);
	dns_name_clone(dns_zone_getorigin(zone), &apexname);
	CHECK(dns_db_findnode(db, &apexname, false, &apexnode));

	/* Add NS RRset */
	dns_rdatalist_tordataset(&rdatalist_ns, &rdataset);
	CHECK(dns_db_addrdataset(db, apexnode, dbversion, 0, &rdataset, 0,
				 NULL));
	dns_rdataset_disassociate(&rdataset);

	/* Add glue A RRset, if any */
	if (!ISC_LIST_EMPTY(rdatalist_a.rdata)) {
		dns_rdatalist_tordataset(&rdatalist_a, &rdataset);
		CHECK(dns_db_addrdataset(db, apexnode, dbversion, 0, &rdataset,
					 0, NULL));
		dns_rdataset_disassociate(&rdataset);
	}

	/* Add glue AAAA RRset, if any */
	if (!ISC_LIST_EMPTY(rdatalist_aaaa.rdata)) {
		dns_rdatalist_tordataset(&rdatalist_aaaa, &rdataset);
		CHECK(dns_db_addrdataset(db, apexnode, dbversion, 0, &rdataset,
					 0, NULL));
		dns_rdataset_disassociate(&rdataset);
	}

	dns_db_closeversion(db, &dbversion, true);
	dns_zone_setdb(zone, db);

	result = ISC_R_SUCCESS;

cleanup:
	dns_rdataset_cleanup(&rdataset);
	if (apexnode != NULL) {
		dns_db_detachnode(&apexnode);
	}
	if (dbversion != NULL) {
		dns_db_closeversion(db, &dbversion, false);
	}
	if (db != NULL) {
		dns_db_detach(&db);
	}
	for (i = 0; rdatalists[i] != NULL; i++) {
		ISC_LIST_FOREACH(rdatalists[i]->rdata, rdata, link) {
			ISC_LIST_UNLINK(rdatalists[i]->rdata, rdata, link);
			dns_rdata_toregion(rdata, &region);
			isc_mem_put(mctx, rdata,
				    sizeof(*rdata) + region.length);
		}
	}

	INSIST(dbversion == NULL);

	return result;
}

/*%
 * Convert a config file zone type into a server zone type.
 */
static dns_zonetype_t
zonetype_fromconfig(const cfg_obj_t *zmap, const cfg_obj_t *tmap) {
	const cfg_obj_t *obj = NULL;

	(void)named_config_findopt(zmap, tmap, CFG_CLAUSE_TYPE, &obj);
	INSIST(obj != NULL);
	return named_config_getzonetype(obj);
}

/*%
 * Helper function for strtoargv().  Pardon the gratuitous recursion.
 */
static isc_result_t
strtoargvsub(isc_mem_t *mctx, char *s, unsigned int *argcp, char ***argvp,
	     unsigned int n) {
	/* Discard leading whitespace. */
	while (*s == ' ' || *s == '\t') {
		s++;
	}

	if (*s == '\0') {
		/* We have reached the end of the string. */
		*argcp = n;
		*argvp = isc_mem_cget(mctx, n, sizeof(char *));
	} else {
		char *p = s;
		while (*p != ' ' && *p != '\t' && *p != '\0') {
			p++;
		}
		if (*p != '\0') {
			*p++ = '\0';
		}

		RETERR(strtoargvsub(mctx, p, argcp, argvp, n + 1));
		(*argvp)[n] = s;
	}
	return ISC_R_SUCCESS;
}

/*%
 * Tokenize the string "s" into whitespace-separated words,
 * return the number of words in '*argcp' and an array
 * of pointers to the words in '*argvp'.  The caller
 * must free the array using isc_mem_put().  The string
 * is modified in-place.
 */
static isc_result_t
strtoargv(isc_mem_t *mctx, char *s, unsigned int *argcp, char ***argvp) {
	return strtoargvsub(mctx, s, argcp, argvp, 0);
}

/*
 * Callback to see if a non-recursive query coming from 'srcaddr' to
 * 'destaddr', with optional key 'mykey' for class 'rdclass' would be
 * delivered to 'myview'.
 *
 * We run this unlocked as both the view list and the interface list
 * are updated when the appropriate task has exclusivity.
 */
static bool
isself(dns_view_t *myview, dns_tsigkey_t *mykey, const isc_sockaddr_t *srcaddr,
       const isc_sockaddr_t *dstaddr, dns_rdataclass_t rdclass,
       void *arg ISC_ATTR_UNUSED) {
	dns_aclenv_t *env = NULL;
	dns_tsigkey_t *key = NULL;
	isc_netaddr_t netsrc;
	isc_netaddr_t netdst;

	/* interfacemgr can be destroyed only in exclusive mode. */
	if (named_g_server->interfacemgr == NULL) {
		return true;
	}

	if (!ns_interfacemgr_listeningon(named_g_server->interfacemgr, dstaddr))
	{
		return false;
	}

	isc_netaddr_fromsockaddr(&netsrc, srcaddr);
	isc_netaddr_fromsockaddr(&netdst, dstaddr);
	env = ns_interfacemgr_getaclenv(named_g_server->interfacemgr);

	ISC_LIST_FOREACH(named_g_server->viewlist, view, link) {
		const dns_name_t *tsig = NULL;

		if (view->matchrecursiveonly) {
			continue;
		}

		if (rdclass != view->rdclass) {
			continue;
		}

		if (mykey != NULL) {
			bool match;
			isc_result_t result;

			result = dns_view_gettsig(view, mykey->name, &key);
			if (result != ISC_R_SUCCESS) {
				continue;
			}
			match = dst_key_compare(mykey->key, key->key);
			dns_tsigkey_detach(&key);
			if (!match) {
				continue;
			}
			tsig = dns_tsigkey_identity(mykey);
		}

		if (dns_acl_allowed(&netsrc, tsig, view->matchclients, env) &&
		    dns_acl_allowed(&netdst, tsig, view->matchdestinations,
				    env))
		{
			return view == myview;
		}
	}

	return false;
}

static const dns_zone_ops_t named_zone_ops = {
	.isself = isself,
	.plugins_free = ns_plugins_free,
	.hooktable_free = ns_hooktable_free,
};

/*%
 * For mirror zones, change "notify yes;" to "notify explicit;", informing the
 * user only if "notify" was explicitly configured rather than inherited from
 * default configuration.
 */
static dns_notifytype_t
process_notifysoatype(dns_notifytype_t ntype, dns_zonetype_t ztype,
		      const char *zname, const cfg_obj_t *obj) {
	/*
	 * Return the original setting if this is not a mirror zone or if the
	 * zone is configured with something else than "notify yes;".
	 */
	if (ztype != dns_zone_mirror || ntype != dns_notifytype_yes) {
		return ntype;
	}

	/*
	 * Only log a message if "notify" was set in the configuration
	 * hierarchy supplied in 'maps'.
	 */
	if (obj != NULL) {
		cfg_obj_log(obj, ISC_LOG_INFO,
			    "'notify explicit;' will be used for mirror zone "
			    "'%s'",
			    zname);
	}

	return dns_notifytype_explicit;
}

static void
process_notify_options(const view_zone_defaults_t *values, dns_zone_t *zone,
		       dns_zone_t *raw) {
	for (size_t i = 0; i < ARRAY_SIZE(values->notify_cfg); i++) {
		const zone_notify_config_t *entry = &values->notify_cfg[i];
		dns_rdatatype_t type = i == 0 ? dns_rdatatype_soa
					      : dns_rdatatype_cds;
		if (i != 0 && !entry->present) {
			continue;
		}
		if (entry->present) {
			dns_zone_setnotifytype(zone, type,
					       entry->notify
						       ? dns_notifytype_yes
						       : dns_notifytype_no);
			if (raw != NULL) {
				dns_zone_setnotifytype(raw, type,
						       dns_notifytype_no);
			}
		}
		dns_zone_setnotifydelay(
			zone, type,
			entry->delay_set ? entry->delay : values->notify_delay);
		dns_zone_setnotifydefer(
			zone, type,
			entry->defer_set ? entry->defer : values->notify_defer);
		dns_zone_setnotifysrc4(zone, type,
				       entry->source_set
					       ? &entry->source
					       : &values->notify_source);
		dns_zone_setnotifysrc6(zone, type,
				       entry->source_v6_set
					       ? &entry->source_v6
					       : &values->notify_source_v6);
	}
}

static void
detach_cfg(void *arg) {
	cfg_obj_t *cfg = (cfg_obj_t *)arg;
	cfg_obj_detach(&cfg);
}

isc_result_t
named_zone_configure(const cfg_obj_t *config,
		     const view_zone_defaults_t *defaults,
		     const cfg_obj_t *zconfig, cfg_aclconfctx_t *aclctx,
		     dns_kasplist_t *kasplist, dns_zone_t *zone,
		     dns_zone_t *raw) {
	isc_result_t result;
	const char *zname;
	dns_rdataclass_t zclass;

	const cfg_obj_t *maps[ZONE_MAPS_SIZE];
	const cfg_obj_t *zoptions = NULL;
	const cfg_obj_t *toptions = NULL;

	const cfg_obj_t *obj = NULL;
	const char *filename = NULL;
	const char *initial_file = NULL;
	const char *kaspname = NULL;

	dns_checkdstype_t checkdstype = dns_checkdstype_yes;
	dns_notifytype_t notifytype = dns_notifytype_yes;
	uint32_t count;
	unsigned int dbargc;
	char **dbargv;
	static char default_dbtype[] = ZONEDB_DEFAULT;
	static char dlz_dbtype[] = "dlz";
	char *cpval = default_dbtype;
	isc_mem_t *mctx = dns_zone_getmctx(zone);
	dns_zonetype_t ztype;
	int i;

	bool multi;
	dns_kasp_t *kasp = NULL;
	bool check = false, fail = false;

	bool ixfrdiff;
	bool use_kasp = false;
	dns_masterformat_t masterformat;
	const dns_master_style_t *masterstyle = &dns_master_style_default;
	isc_stats_t *zoneqrystats;
	isc_statsmulti_t *rcvquerystats;
	dns_stats_t *dnssecsignstats;
	dns_zonestat_level_t statlevel = dns_zonestat_none;
	dns_ttl_t maxttl = 0; /* unlimited */
	dns_zone_t *mayberaw = (raw != NULL) ? raw : zone;
	bool transferinsecs = ns_server_getoption(named_g_server->sctx,
						  NS_SERVER_TRANSFERINSECS);

	REQUIRE(config != NULL);
	REQUIRE(zconfig != NULL);

	i = 0;

	zoptions = cfg_tuple_get(zconfig, "options");
	INSIST(zoptions != NULL);
	maps[i] = zoptions;
	i++;

	toptions = named_zone_templateopts(config, zoptions);
	if (toptions != NULL) {
		maps[i] = toptions;
		i++;
	}

	maps[i] = NULL;
	view_zone_defaults_t values = zone_options(zoptions, toptions,
						   *defaults);
	CHECK(values.result);

	/*
	 * Configure values common to all zone types.
	 */

	zname = cfg_obj_asstring(cfg_tuple_get(zconfig, "name"));

	CHECK(named_config_getclass(cfg_tuple_get(zconfig, "class"),
				    dns_zone_getview(zone)->rdclass, &zclass));
	dns_zone_setclass(zone, zclass);
	if (raw != NULL) {
		dns_zone_setclass(raw, zclass);
	}

	ztype = zonetype_fromconfig(zoptions, toptions);
	if (raw != NULL) {
		dns_zone_settype(raw, ztype);
		dns_zone_settype(zone, dns_zone_primary);
	} else {
		dns_zone_settype(zone, ztype);
	}

	obj = NULL;
	result = named_config_get(maps, CFG_CLAUSE_DATABASE, &obj);
	if (result == ISC_R_SUCCESS) {
		cpval = isc_mem_strdup(mctx, cfg_obj_asstring(obj));
	}

	obj = NULL;
	result = named_config_get(maps, CFG_CLAUSE_DLZ, &obj);
	if (result == ISC_R_SUCCESS) {
		const char *dlzname = cfg_obj_asstring(obj);
		size_t len = strlen(dlzname) + 5;
		cpval = isc_mem_allocate(mctx, len);
		snprintf(cpval, len, "dlz %s", dlzname);
	}

	result = strtoargv(mctx, cpval, &dbargc, &dbargv);
	if (result != ISC_R_SUCCESS && cpval != default_dbtype) {
		isc_mem_free(mctx, cpval);
		CHECK(result);
	}

	/*
	 * ANSI C is strange here.  There is no logical reason why (char **)
	 * cannot be promoted automatically to (const char * const *) by the
	 * compiler w/o generating a warning.
	 */
	dns_zone_setdbtype(zone, dbargc, (const char *const *)dbargv);
	isc_mem_cput(mctx, dbargv, dbargc, sizeof(*dbargv));
	if (cpval != default_dbtype && cpval != dlz_dbtype) {
		isc_mem_free(mctx, cpval);
	}

	obj = NULL;
	result = named_config_get(maps, CFG_CLAUSE_FILE, &obj);
	if (result == ISC_R_SUCCESS) {
		filename = cfg_obj_asstring(obj);
	}

	obj = NULL;
	result = named_config_get(maps, CFG_CLAUSE_INITIAL_FILE, &obj);
	if (result == ISC_R_SUCCESS) {
		initial_file = cfg_obj_asstring(obj);
	}

	if (ztype == dns_zone_secondary || ztype == dns_zone_mirror) {
		masterformat = dns_masterformat_raw;
	} else {
		masterformat = dns_masterformat_text;
	}
	if (values.masterfile_format_set) {
		masterformat = values.masterfile_format;
	}
	masterstyle = values.masterfile_style;
	dns_zone_setmaxrecords(mayberaw, values.max_records);
	if (zone != mayberaw) {
		dns_zone_setmaxrecords(zone, 0);
	}

	dns_zone_setmaxrrperset(mayberaw, values.max_records_per_type);
	if (zone != mayberaw) {
		dns_zone_setmaxrrperset(zone, 0);
	}

	dns_zone_setmaxtypepername(mayberaw, values.max_types_per_name);
	if (zone != mayberaw) {
		dns_zone_setmaxtypepername(zone, 0);
	}

	if (raw != NULL && filename != NULL) {
#define SIGNED ".signed"
		size_t signedlen = strlen(filename) + sizeof(SIGNED);
		char *signedname;

		dns_zone_setfile(raw, filename, initial_file, masterformat,
				 masterstyle);
		signedname = isc_mem_get(mctx, signedlen);

		(void)snprintf(signedname, signedlen, "%s" SIGNED, filename);
		dns_zone_setfile(zone, signedname, NULL, dns_masterformat_raw,
				 NULL);
		isc_mem_put(mctx, signedname, signedlen);
	} else {
		dns_zone_setfile(zone, filename, initial_file, masterformat,
				 masterstyle);
	}

	obj = NULL;
	result = named_config_get(maps, CFG_CLAUSE_JOURNAL, &obj);
	if (result == ISC_R_SUCCESS) {
		dns_zone_setjournal(mayberaw, cfg_obj_asstring(obj));
	}

	/*
	 * Notify messages are processed by the raw zone if it exists.
	 */
	if (ztype == dns_zone_secondary || ztype == dns_zone_mirror) {
		CHECK(configure_zone_acl(zconfig, defaults, config,
					 allow_notify, aclctx, mayberaw,
					 dns_zone_setnotifyacl,
					 dns_zone_clearnotifyacl));
	}

	/*
	 * XXXAG This probably does not make sense for stubs.
	 */
	CHECK(configure_zone_acl(zconfig, defaults, config, allow_query, aclctx,
				 zone, dns_zone_setqueryacl,
				 dns_zone_clearqueryacl));

	CHECK(configure_zone_acl(zconfig, defaults, config, allow_query_on,
				 aclctx, zone, dns_zone_setqueryonacl,
				 dns_zone_clearqueryonacl));

	statlevel = values.zone_statistics;
	dns_zone_setstatlevel(zone, statlevel);

	zoneqrystats = NULL;
	rcvquerystats = NULL;
	dnssecsignstats = NULL;
	if (statlevel == dns_zonestat_full) {
		isc_stats_create(mctx, &zoneqrystats, ns_statscounter_max);
		dns_rdatatypestats_create(mctx, &rcvquerystats);
		dns_dnssecsignstats_create(mctx, &dnssecsignstats);
	}
	dns_zone_setrequeststats(zone, zoneqrystats);
	dns_zone_setrcvquerystats(zone, rcvquerystats);
	dns_zone_setdnssecsignstats(zone, dnssecsignstats);

	if (zoneqrystats != NULL) {
		isc_stats_detach(&zoneqrystats);
	}

	if (rcvquerystats != NULL) {
		isc_statsmulti_detach(&rcvquerystats);
	}

	if (dnssecsignstats != NULL) {
		dns_stats_detach(&dnssecsignstats);
	}

	/*
	 * Configure authoritative zone functionality.  This applies
	 * to primary servers (type "primary") and secondaries
	 * acting as primaries (type "secondary"), but not to stubs.
	 */
	if (ztype != dns_zone_stub && ztype != dns_zone_staticstub &&
	    ztype != dns_zone_redirect)
	{
		bool logreports = false;

		/* Make a reference to the default policy. */
		result = dns_kasplist_find(kasplist, "default", &kasp);
		INSIST(result == ISC_R_SUCCESS && kasp != NULL);
		dns_zone_setdefaultkasp(zone, kasp);
		dns_kasp_detach(&kasp);

		obj = NULL;
		if (values.dnssec_policy != NULL) {
			kaspname = values.dnssec_policy;
			if (strcmp(kaspname, "none") != 0) {
				result = dns_kasplist_find(kasplist, kaspname,
							   &kasp);
				if (result != ISC_R_SUCCESS) {
					cfg_obj_log(
						zconfig, ISC_LOG_ERROR,
						"dnssec-policy '%s' not found ",
						kaspname);
					CHECK(result);
				}
				dns_zone_setkasp(zone, kasp);
				use_kasp = true;
			}
		}
		if (!use_kasp) {
			dns_zone_setkasp(zone, NULL);
		}

		dns_zone_setoption(zone, DNS_ZONEOPT_ZONEVERSION,
				   values.provide_zoneversion);

		notifytype = values.notify;
		notifytype = process_notifysoatype(notifytype, ztype, zname,
						   values.notify_source_config);
		if (raw != NULL) {
			dns_zone_setnotifytype(raw, dns_rdatatype_soa,
					       dns_notifytype_no);
		}
		dns_zone_setnotifytype(zone, dns_rdatatype_soa, notifytype);

		obj = NULL;
		result = named_config_get(maps, CFG_CLAUSE_ALSO_NOTIFY, &obj);
		if (notifytype == dns_notifytype_yes ||
		    notifytype == dns_notifytype_explicit ||
		    (notifytype == dns_notifytype_masteronly &&
		     ztype == dns_zone_primary))
		{
			dns_ipkeylist_t ipkl;
			dns_ipkeylist_init(&ipkl);

			if (obj != NULL) {
				result = named_config_getipandkeylist(
					config, obj, mctx, &ipkl);
				if (result != ISC_R_SUCCESS) {
					dns_ipkeylist_clear(mctx, &ipkl);
					goto cleanup;
				}
			}
			const dns_ipkeylist_t *dest =
				obj != NULL ? &ipkl : &defaults->also_notify;
			dns_zone_setalsonotify(zone, dest->addrs, dest->sources,
					       dest->keys, dest->tlss,
					       dest->count);
			dns_ipkeylist_clear(mctx, &ipkl);
		} else {
			dns_zone_setalsonotify(zone, NULL, NULL, NULL, NULL, 0);
		}

		dns_zone_setparentalsrc4(zone, &values.parental_source);

		dns_zone_setparentalsrc6(zone, &values.parental_source_v6);

		dns_zone_setoption(zone, DNS_ZONEOPT_NOTIFYTOSOA,
				   values.notify_to_soa);

		dns_zone_setops(zone, &named_zone_ops);
		dns_zone_setisself(zone, true, NULL);

		CHECK(configure_zone_acl(
			zconfig, defaults, config, allow_transfer, aclctx, zone,
			dns_zone_setxfracl, dns_zone_clearxfracl));

		dns_zone_setmaxxfrout(
			zone, transferinsecs
				      ? values.max_transfer_time_out
				      : values.max_transfer_time_out * 60);

		dns_zone_setidleout(
			zone, transferinsecs
				      ? values.max_transfer_idle_out
				      : values.max_transfer_idle_out * 60);

		if (raw != NULL) {
			dns_zone_setjournalsize(raw, values.max_journal_size);
		}
		dns_zone_setjournalsize(zone, values.max_journal_size);

		ixfrdiff = values.ixfr_from_differences == zone_ixfr_yes ||
			   (values.ixfr_from_differences == zone_ixfr_primary &&
			    ztype == dns_zone_primary) ||
			   (values.ixfr_from_differences ==
				    zone_ixfr_secondary &&
			    ztype == dns_zone_secondary);
		if (raw != NULL) {
			dns_zone_setoption(raw, DNS_ZONEOPT_IXFRFROMDIFFS,
					   true);
			dns_zone_setoption(zone, DNS_ZONEOPT_IXFRFROMDIFFS,
					   false);
		} else {
			dns_zone_setoption(zone, DNS_ZONEOPT_IXFRFROMDIFFS,
					   ixfrdiff);
		}

		dns_zone_setixfrratio(zone, values.max_ixfr_ratio);

		dns_zone_setrequestexpire(zone, values.request_expire);

		dns_zone_setrequestixfr(zone, values.request_ixfr);

		dns_zone_setrequestixfrmaxdiffs(zone,
						values.request_ixfr_max_diffs);

		zone_check_t names = ztype == dns_zone_primary
					     ? values.check_names_primary
					     : values.check_names_secondary;
		check = names != zone_check_ignore;
		fail = names == zone_check_fail;
		if (raw != NULL) {
			dns_zone_setoption(raw, DNS_ZONEOPT_CHECKNAMES, check);
			dns_zone_setoption(raw, DNS_ZONEOPT_CHECKNAMESFAIL,
					   fail);
			dns_zone_setoption(zone, DNS_ZONEOPT_CHECKNAMES, false);
			dns_zone_setoption(zone, DNS_ZONEOPT_CHECKNAMESFAIL,
					   false);
		} else {
			dns_zone_setoption(zone, DNS_ZONEOPT_CHECKNAMES, check);
			dns_zone_setoption(zone, DNS_ZONEOPT_CHECKNAMESFAIL,
					   fail);
		}

		dns_zone_setoption(zone, DNS_ZONEOPT_CHECKSIBLING,
				   values.check_sibling);

		dns_zone_setoption(zone, DNS_ZONEOPT_CHECKSPF,
				   values.check_spf != zone_check_ignore);

		dns_zone_setoption(zone, DNS_ZONEOPT_CHECKSVCB,
				   values.check_svcb);

		dns_zone_setzeronosoattl(zone, values.zero_no_soa_ttl);

		dns_zone_setoption(zone, DNS_ZONEOPT_NSEC3TESTZONE,
				   values.nsec3_test_zone);

		obj = NULL;
		result = named_config_get(maps, CFG_CLAUSE_LOG_REPORT_CHANNEL,
					  &obj);
		if (result == ISC_R_SUCCESS) {
			logreports = cfg_obj_asboolean(obj);
			dns_zone_setoption(zone, DNS_ZONEOPT_LOGREPORTS,
					   logreports);
		}
		{
			dns_name_t report;
			dns_name_init(&report);
			isc_region_t region = {
				.base = values.report_channel,
				.length = values.report_channel_length
			};
			dns_name_fromregion(&report, &region);
			dns_name_t *rad = &report;
			const char *adstr =
				cfg_obj_asstring(values.report_channel_source);
			dns_name_t *zn = dns_zone_getorigin(zone);
			obj = values.report_channel_source;
			if (logreports || dns_name_isroot(rad)) {
				/* Disable RC for error-logging zones or root */
				dns_zone_setrad(zone, NULL);
			} else if (dns_name_equal(rad, zn)) {
				/*
				 * It's illegal to set a matching agent
				 * domain at the zone level, but it could
				 * be set in options/view. If so, and the
				 * matching zone doesn't log reports, warn.
				 */
				cfg_obj_log(obj, ISC_LOG_WARNING,
					    "send-report-channel is set to "
					    "'%s' but that zone does not have "
					    "log-report-channel set",
					    zname);
				dns_zone_setrad(zone, NULL);
			} else if (dns_name_issubdomain(rad, zn)) {
				cfg_obj_log(obj, ISC_LOG_WARNING,
					    "send-report-channel '%s' ignored "
					    "for zone '%s' because it is a "
					    "subdomain of the zone",
					    adstr, zname);
				dns_zone_setrad(zone, NULL);
			} else {
				dns_zone_setrad(zone, rad);
			}
		}

		process_notify_options(&values, zone, raw);

	} else if (ztype == dns_zone_redirect) {
		dns_zone_setnotifytype(zone, dns_rdatatype_soa,
				       dns_notifytype_no);
		dns_zone_setnotifytype(zone, dns_rdatatype_cds,
				       dns_notifytype_no);

		if (raw != NULL) {
			dns_zone_setjournalsize(raw, values.max_journal_size);
		}
		dns_zone_setjournalsize(zone, values.max_journal_size);
	}

	if (use_kasp) {
		maxttl = dns_kasp_zonemaxttl(dns_zone_getkasp(zone), false);
	} else {
		maxttl = values.max_zone_ttl;
	}
	dns_zone_setmaxttl(zone, maxttl);
	if (raw != NULL) {
		dns_zone_setmaxttl(raw, maxttl);
	}

	/*
	 * Configure update-related options.  These apply to
	 * primary servers only.
	 */
	if (ztype == dns_zone_primary) {
		dns_acl_t *updateacl;

		CHECK(configure_zone_acl(zconfig, defaults, config,
					 allow_update, aclctx, mayberaw,
					 dns_zone_setupdateacl,
					 dns_zone_clearupdateacl));

		updateacl = dns_zone_getupdateacl(mayberaw);
		if (updateacl != NULL && dns_acl_isinsecure(updateacl)) {
			isc_log_write(DNS_LOGCATEGORY_SECURITY,
				      NAMED_LOGMODULE_SERVER, ISC_LOG_WARNING,
				      "zone '%s' allows unsigned updates "
				      "from remote hosts, which is insecure",
				      zname);
		}

		CHECK(configure_zone_ssutable(zoptions, toptions, mayberaw,
					      zname));
	}

	/*
	 * Configure DNSSEC signing. These apply to primary zones or zones that
	 * use inline-signing (raw != NULL).
	 */
	if (ztype == dns_zone_primary || raw != NULL) {
		if (use_kasp) {
			int seconds;

			if (dns_kasp_nsec3(kasp)) {
				result = dns_zone_setnsec3param(
					zone, 1, dns_kasp_nsec3flags(kasp),
					dns_kasp_nsec3iter(kasp),
					&(isc_region_t){
						.length = dns_kasp_nsec3saltlen(
							kasp),
					},
					true, false);
			} else {
				result = dns_zone_setnsec3param(
					zone, 0, 0, 0, NULL, true, false);
			}
			INSIST(result == ISC_R_SUCCESS);

			seconds = (uint32_t)dns_kasp_sigvalidity_dnskey(kasp);
			dns_zone_setkeyvalidityinterval(zone, seconds);

			seconds = (uint32_t)dns_kasp_sigvalidity(kasp);
			dns_zone_setsigvalidityinterval(zone, seconds);

			seconds = (uint32_t)dns_kasp_sigrefresh(kasp);
			dns_zone_setsigresigninginterval(zone, seconds);
		}

		if (values.key_directory != NULL) {
			dns_zone_setkeydirectory(zone, values.key_directory);
		}

		dns_zone_setsignatures(zone, values.sig_signing_signatures);

		dns_zone_setnodes(zone, values.sig_signing_nodes);

		dns_zone_setprivatetype(zone, values.sig_signing_type);

		CHECK(dns_zone_setrefreshkeyinterval(
			zone, values.dnssec_loadkeys_interval));
	}

	if (ztype == dns_zone_secondary || ztype == dns_zone_mirror) {
		CHECK(configure_zone_acl(zconfig, defaults, config,
					 allow_update_forwarding, aclctx,
					 mayberaw, dns_zone_setforwardacl,
					 dns_zone_clearforwardacl));
	}

	/*%
	 * Configure parental agents, applies to primary and secondary zones.
	 */
	if (ztype == dns_zone_primary || ztype == dns_zone_secondary) {
		const cfg_obj_t *parentals = NULL;
		(void)named_config_get(maps, CFG_CLAUSE_PARENTAL_AGENTS,
				       &parentals);
		if (parentals != NULL) {
			dns_ipkeylist_t ipkl;
			dns_ipkeylist_init(&ipkl);
			CHECK(named_config_getipandkeylist(config, parentals,
							   mctx, &ipkl));
			dns_zone_setparentals(zone, ipkl.addrs, ipkl.sources,
					      ipkl.keys, ipkl.tlss, ipkl.count);
			dns_ipkeylist_clear(mctx, &ipkl);
		} else {
			dns_zone_setparentals(zone, NULL, NULL, NULL, NULL, 0);
		}

		obj = NULL;
		result = named_config_get(maps, CFG_CLAUSE_CHECKDS, &obj);
		if (result == ISC_R_SUCCESS) {
			if (cfg_obj_isboolean(obj)) {
				if (cfg_obj_asboolean(obj)) {
					checkdstype = dns_checkdstype_yes;
				} else {
					checkdstype = dns_checkdstype_no;
				}
			} else {
				const char *str = cfg_obj_asstring(obj);
				if (strcasecmp(str, "explicit") == 0) {
					checkdstype = dns_checkdstype_explicit;
				} else {
					UNREACHABLE();
				}
			}
		} else if (parentals != NULL) {
			checkdstype = dns_checkdstype_explicit;
		} else {
			checkdstype = dns_checkdstype_yes;
		}
		if (raw != NULL) {
			dns_zone_setcheckdstype(raw, dns_checkdstype_no);
		}
		dns_zone_setcheckdstype(zone, checkdstype);
	}

	/*%
	 * Configure primary zone functionality.
	 */
	if (ztype == dns_zone_primary) {
		check = values.check_wildcard;
		dns_zone_setoption(mayberaw, DNS_ZONEOPT_CHECKWILDCARD, check);

		check = values.check_dup_records != zone_check_ignore;
		fail = values.check_dup_records == zone_check_fail;
		dns_zone_setoption(mayberaw, DNS_ZONEOPT_CHECKDUPRR, check);
		dns_zone_setoption(mayberaw, DNS_ZONEOPT_CHECKDUPRRFAIL, fail);

		check = values.check_mx != zone_check_ignore;
		fail = values.check_mx == zone_check_fail;
		dns_zone_setoption(mayberaw, DNS_ZONEOPT_CHECKMX, check);
		dns_zone_setoption(mayberaw, DNS_ZONEOPT_CHECKMXFAIL, fail);

		dns_zone_setoption(mayberaw, DNS_ZONEOPT_CHECKINTEGRITY,
				   values.check_integrity);

		dns_zone_setoption(mayberaw, DNS_ZONEOPT_WARNMXCNAME,
				   values.check_mx_cname != zone_check_fail);
		dns_zone_setoption(mayberaw, DNS_ZONEOPT_IGNOREMXCNAME,
				   values.check_mx_cname == zone_check_ignore);

		dns_zone_setoption(mayberaw, DNS_ZONEOPT_WARNSRVCNAME,
				   values.check_srv_cname != zone_check_fail);
		dns_zone_setoption(mayberaw, DNS_ZONEOPT_IGNORESRVCNAME,
				   values.check_srv_cname == zone_check_ignore);

		dns_zone_setserialupdatemethod(zone,
					       values.serial_update_method);
	}

	/*
	 * Configure secondary zone functionality.
	 */
	switch (ztype) {
	case dns_zone_mirror:
		/*
		 * Disable outgoing zone transfers for mirror zones unless they
		 * are explicitly enabled by zone configuration.
		 */
		obj = NULL;
		(void)named_config_get(maps, CFG_CLAUSE_ALLOW_TRANSFER, &obj);
		if (obj == NULL) {
			dns_acl_t *none = NULL;
			dns_acl_none(mctx, &none);
			dns_zone_setxfracl(zone, none);
			dns_acl_detach(&none);
		}
		FALLTHROUGH;
	case dns_zone_secondary:
	case dns_zone_stub:
	case dns_zone_redirect:
		count = 0;
		obj = NULL;
		(void)named_config_get(maps, CFG_CLAUSE_PRIMARIES, &obj);
		if (obj == NULL) {
			(void)named_config_get(maps, CFG_CLAUSE_MASTERS, &obj);
		}

		/*
		 * Use the built-in primary server list if one was not
		 * explicitly specified and this is a root zone mirror.
		 */
		if (obj == NULL && ztype == dns_zone_mirror &&
		    dns_name_isroot(dns_zone_getorigin(zone)))
		{
			result = named_config_getremotesdef(
				config, CFG_CLAUSE_REMOTE_SERVERS,
				DEFAULT_IANA_ROOT_ZONE_PRIMARIES, &obj);
			CHECK(result);
		}
		if (obj != NULL) {
			dns_ipkeylist_t ipkl;
			dns_ipkeylist_init(&ipkl);

			CHECK(named_config_getipandkeylist(config, obj, mctx,
							   &ipkl));
			dns_zone_setprimaries(mayberaw, ipkl.addrs,
					      ipkl.sources, ipkl.keys,
					      ipkl.tlss, ipkl.count);
			count = ipkl.count;
			dns_ipkeylist_clear(mctx, &ipkl);
		} else {
			dns_zone_setprimaries(mayberaw, NULL, NULL, NULL, NULL,
					      0);
		}

		multi = false;
		if (count > 1) {
			multi = values.multi_master;
		}
		dns_zone_setoption(mayberaw, DNS_ZONEOPT_MULTIMASTER, multi);

		uint32_t traffic_bytes = values.min_transfer_bytes;
		uint32_t time_minutes = values.min_transfer_minutes;
		dns_zone_setminxfrratein(mayberaw, traffic_bytes,
					 transferinsecs ? time_minutes
							: time_minutes * 60);

		dns_zone_setmaxxfrin(
			mayberaw, transferinsecs
					  ? values.max_transfer_time_in
					  : values.max_transfer_time_in * 60);

		dns_zone_setidlein(mayberaw,
				   transferinsecs
					   ? values.max_transfer_idle_in
					   : values.max_transfer_idle_in * 60);

		dns_zone_setmaxrefreshtime(mayberaw, values.max_refresh_time);

		dns_zone_setminrefreshtime(mayberaw, values.min_refresh_time);

		dns_zone_setmaxretrytime(mayberaw, values.max_retry_time);

		dns_zone_setminretrytime(mayberaw, values.min_retry_time);

		dns_zone_setxfrsource4(mayberaw, &values.transfer_source);

		dns_zone_setxfrsource6(mayberaw, &values.transfer_source_v6);

		dns_zone_setoption(mayberaw, DNS_ZONEOPT_TRYTCPREFRESH,
				   values.try_tcp_refresh);
		break;

	case dns_zone_staticstub:
		CHECK(configure_staticstub(zoptions, toptions, zone, zname,
					   default_dbtype));
		break;

	default:
		break;
	}

	/* Save the configuration for later use */
	cfg_obj_t *cfg = UNCONST(zconfig);
	cfg_obj_ref(cfg);
	dns_zone_setcfg(zone, (void *)cfg, detach_cfg);

	result = ISC_R_SUCCESS;

cleanup:
	if (kasp != NULL) {
		dns_kasp_detach(&kasp);
	}
	return result;
}

/*
 * Set up a DLZ zone as writeable
 */
isc_result_t
named_zone_configure_writeable_dlz(dns_dlzdb_t *dlzdatabase, dns_zone_t *zone,
				   dns_rdataclass_t rdclass, dns_name_t *name) {
	dns_db_t *db = NULL;
	isc_result_t result;

	dns_zone_settype(zone, dns_zone_dlz);
	RETERR(dns_sdlz_setdb(dlzdatabase, rdclass, name, &db));
	result = dns_zone_dlzpostload(zone, db);
	dns_db_detach(&db);
	return result;
}

bool
named_zone_reusable(dns_zone_t *zone, const cfg_obj_t *zconfig,
		    const view_zone_defaults_t *defaults,
		    const cfg_obj_t *config, dns_kasplist_t *kasplist) {
	const cfg_obj_t *zoptions = NULL;
	const cfg_obj_t *toptions = NULL;
	const cfg_obj_t *obj = NULL;
	const char *cfilename = NULL;
	const char *zfilename = NULL;
	dns_zone_t *raw = NULL;
	bool has_raw, inline_signing;
	dns_zonetype_t ztype;

	zoptions = cfg_tuple_get(zconfig, "options");
	toptions = named_zone_templateopts(config, zoptions);

	/*
	 * We always reconfigure a static-stub zone for simplicity, assuming
	 * the amount of data to be loaded is small.
	 */
	if (zonetype_fromconfig(zoptions, toptions) == dns_zone_staticstub) {
		dns_zone_log(zone, ISC_LOG_DEBUG(1),
			     "not reusable: staticstub");
		return false;
	}

	/* If there's a raw zone, use that for filename and type comparison */
	dns_zone_getraw(zone, &raw);
	if (raw != NULL) {
		zfilename = dns_zone_getfile(raw);
		ztype = dns_zone_gettype(raw);
		dns_zone_detach(&raw);
		has_raw = true;
	} else {
		zfilename = dns_zone_getfile(zone);
		ztype = dns_zone_gettype(zone);
		has_raw = false;
	}

	inline_signing = named_zone_inlinesigning(zconfig, defaults, config,
						  kasplist);
	if (!inline_signing && has_raw) {
		dns_zone_log(zone, ISC_LOG_DEBUG(1),
			     "not reusable: old zone was inline-signing");
		return false;
	} else if (inline_signing && !has_raw) {
		dns_zone_log(zone, ISC_LOG_DEBUG(1),
			     "not reusable: old zone was not inline-signing");
		return false;
	}

	if (zonetype_fromconfig(zoptions, toptions) != ztype) {
		dns_zone_log(zone, ISC_LOG_DEBUG(1),
			     "not reusable: type mismatch");
		return false;
	}

	obj = NULL;
	(void)named_config_findopt(zoptions, toptions, CFG_CLAUSE_FILE, &obj);
	if (obj != NULL) {
		cfilename = cfg_obj_asstring(obj);
	} else {
		cfilename = NULL;
	}
	if (!((cfilename == NULL && zfilename == NULL) ||
	      (cfilename != NULL && zfilename != NULL &&
	       strcmp(cfilename, zfilename) == 0)))
	{
		dns_zone_log(zone, ISC_LOG_DEBUG(1),
			     "not reusable: filename mismatch");
		return false;
	}

	return true;
}

bool
named_zone_inlinesigning(const cfg_obj_t *zconfig,
			 const view_zone_defaults_t *defaults,
			 const cfg_obj_t *config, dns_kasplist_t *kasplist) {
	const cfg_obj_t *maps[ZONE_MAPS_SIZE] = { 0 };
	const cfg_obj_t *signing = NULL;
	const cfg_obj_t *policy = NULL;
	const cfg_obj_t *toptions = NULL;
	dns_kasp_t *kasp = NULL;
	isc_result_t res;
	bool inline_signing = false;
	int i = 0;

	maps[i] = cfg_tuple_get(zconfig, "options");
	i++;

	if (config != NULL) {
		toptions = named_zone_templateopts(config, maps[0]);
		if (toptions != NULL) {
			maps[i] = toptions;
			i++;
		}
	}

	maps[i] = NULL;

	const char *policyname = defaults->dnssec_policy;
	if (named_config_get(maps, CFG_CLAUSE_DNSSEC_POLICY, &policy) ==
	    ISC_R_SUCCESS)
	{
		policyname = cfg_obj_asstring(policy);
	}
	if (policyname == NULL || strcmp(policyname, "none") == 0) {
		return false;
	}
	res = dns_kasplist_find(kasplist, policyname, &kasp);
	if (res != ISC_R_SUCCESS) {
		return false;
	}

	inline_signing = dns_kasp_inlinesigning(kasp);
	dns_kasp_detach(&kasp);

	/*
	 * The zone option 'inline-signing' may override the value in
	 * dnssec-policy. This is a zone-only option, so look in the
	 * zone and template blocks only.
	 */
	res = named_config_get(maps, CFG_CLAUSE_INLINE_SIGNING, &signing);
	if (res == ISC_R_SUCCESS && cfg_obj_isboolean(signing)) {
		return cfg_obj_asboolean(signing);
	}

	return inline_signing;
}

const cfg_obj_t *
named_zone_templateopts(const cfg_obj_t *config, const cfg_obj_t *zoptions) {
	const cfg_obj_t *templates = NULL;
	const cfg_obj_t *obj = NULL;

	(void)cfg_map_get(config, CFG_CLAUSE_TEMPLATE, &templates);
	(void)cfg_map_get(zoptions, CFG_CLAUSE_TEMPLATE, &obj);
	if (obj != NULL && templates != NULL) {
		const char *tmplname = cfg_obj_asstring(obj);
		CFG_LIST_FOREACH(templates, e) {
			const cfg_obj_t *t = cfg_tuple_get(cfg_listelt_value(e),
							   "name");
			if (strcasecmp(cfg_obj_asstring(t), tmplname) == 0) {
				return cfg_tuple_get(cfg_listelt_value(e),
						     "options");
			}
		}
	}

	return NULL;
}

isc_result_t
named_zone_loadplugins(dns_zone_t *zone, const cfg_obj_t *config,
		       const cfg_obj_t *toptions, const cfg_obj_t *zoptions,
		       cfg_aclconfctx_t *aclctx) {
	isc_result_t result = ISC_R_SUCCESS;
	const cfg_obj_t *zpluginlist = NULL;
	const cfg_obj_t *tpluginlist = NULL;

	/*
	 * If the zone previously had any loaded plugins, unload them:
	 * they might not be needed anymore, or they might hold state
	 * that's now obsolete.
	 */
	dns_zone_unloadplugins(zone);
	dns_zone_setops(zone, &named_zone_ops);

	/*
	 * Load zone-specific plugin instances.
	 */
	if (toptions != NULL) {
		(void)cfg_map_get(toptions, CFG_CLAUSE_PLUGIN, &tpluginlist);
	}

	if (zoptions != NULL) {
		(void)cfg_map_get(zoptions, CFG_CLAUSE_PLUGIN, &zpluginlist);
	}

	if (tpluginlist != NULL || zpluginlist != NULL) {
		ns_hook_data_t hookdata = {
			.pluginctx = { .source = NS_HOOKSOURCE_ZONE,
				       .origin = dns_zone_getorigin(zone) }
		};
		isc_mem_t *zmctx = dns_zone_getmctx(zone);

		ns_hooktable_create(zmctx, &hookdata.hooktable);
		dns_zone_sethooktable(zone, hookdata.hooktable);

		ns_plugins_create(zmctx, &hookdata.plugins);
		dns_zone_setplugins(zone, hookdata.plugins);

		RETERR(cfg_pluginlist_foreach(config, tpluginlist, aclctx,
					      named_register_one_plugin,
					      &hookdata));

		result = cfg_pluginlist_foreach(config, zpluginlist, aclctx,
						named_register_one_plugin,
						&hookdata);
	}

	return result;
}
