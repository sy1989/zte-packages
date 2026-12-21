/*
 * zte-tr069-apply - tightly restricted setuid helper for TR069 auto-apply.
 *
 * The CWMP daemon runs as the unprivileged 'easycwmp' user (UID 3000) so
 * that ip rule uidrange can pin all its traffic to the isolated TR069
 * routing table. That UID cannot write /etc/config, so ACS-downlinked
 * SetParameterValues would otherwise be lost.
 *
 * This helper is the ONLY privilege escalation in the whole design. It is
 * deliberately tiny and non-generic:
 *   - refuses every caller except real UID 3000 (CWMP_UID);
 *   - accepts only a fixed parameter name + value pair, never a UCI path;
 *   - the parameter name must match one of the hardcoded TR-098
 *     ManagementServer entries below;
 *   - only the 'easycwmp' UCI package is ever touched - no network/firewall/
 *     wireless config can be reached even if the caller is compromised;
 *   - no shell, no exec, no environment input -> no injection surface.
 *
 * Invocation: zte-tr069-apply <parameter> <value>
 *   e.g. zte-tr069-apply InternetGatewayDevice.ManagementServer.URL http://...
 *
 * The caller (easycwmp-wrapper) decides whether to invoke this at all, based
 * on tr069.main.auto_apply. Default off.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <unistd.h>
#include <uci.h>

#ifndef CWMP_UID
#define CWMP_UID 3000
#endif

#define MAX_VALUE 1024

/* TR-098 ManagementServer path -> easycwmp UCI target.
   These are the only parameters the ACS is allowed to auto-apply. */
struct whitelist_entry {
	const char *param;
	const char *section;
	const char *option;
};

static const struct whitelist_entry whitelist[] = {
	{ "InternetGatewayDevice.ManagementServer.URL",                   "@acs[0]", "url"                },
	{ "InternetGatewayDevice.ManagementServer.Username",              "@acs[0]", "username"           },
	{ "InternetGatewayDevice.ManagementServer.Password",              "@acs[0]", "password"           },
	{ "InternetGatewayDevice.ManagementServer.PeriodicInformEnable",  "@acs[0]", "periodic_enable"    },
	{ "InternetGatewayDevice.ManagementServer.PeriodicInformInterval","@acs[0]", "periodic_interval"  },
	{ "InternetGatewayDevice.ManagementServer.PeriodicInformTime",    "@acs[0]", "periodic_time"      },
	{ "InternetGatewayDevice.ManagementServer.ParameterKey",          "@acs[0]", "parameter_key"      },
	{ "InternetGatewayDevice.ManagementServer.ConnectionRequestUsername", "@local[0]", "username"     },
	{ "InternetGatewayDevice.ManagementServer.ConnectionRequestPassword", "@local[0]", "password"     },
	{ NULL, NULL, NULL }
};

/* Reject control characters and over-long values; keep printable ASCII/UTF-8
   bytes. Values here are URLs, usernames, passwords, integers and dates. */
static int value_ok(const char *v)
{
	const unsigned char *p;
	size_t n = 0;

	if (!v)
		return 0;
	for (p = (const unsigned char *)v; *p; p++, n++) {
		if (n >= MAX_VALUE)
			return 0;
		if (*p < 0x20 || *p == 0x7f)
			return 0;
	}
	return 1;
}

static const struct whitelist_entry *resolve(const char *param)
{
	int i;
	for (i = 0; whitelist[i].param; i++)
		if (!strcmp(param, whitelist[i].param))
			return &whitelist[i];
	return NULL;
}

static int uci_write(const char *section, const char *option, const char *value)
{
	struct uci_context *ctx;
	struct uci_ptr ptr;
	char path[128];
	int rc = -1;

	ctx = uci_alloc_context();
	if (!ctx)
		return -1;

	snprintf(path, sizeof(path), "easycwmp.%s.%s", section, option);
	memset(&ptr, 0, sizeof(ptr));
	if (uci_lookup_ptr(ctx, &ptr, path, 1) != UCI_OK)
		goto done;
	ptr.value = value;
	if (uci_set(ctx, &ptr) != UCI_OK)
		goto done;
	if (uci_commit(ctx, &ptr.p, 0) != UCI_OK)
		goto done;
	rc = 0;

done:
	uci_free_context(ctx);
	return rc;
}

int main(int argc, char **argv)
{
	const struct whitelist_entry *e;

	/* Only the isolated CWMP user may call this helper. setuid root is
	   harmless to everyone else because of this check. */
	if (getuid() != CWMP_UID)
		return 1;
	if (argc != 3)
		return 2;

	e = resolve(argv[1]);
	if (!e || !value_ok(argv[2]))
		return 3;

	return uci_write(e->section, e->option, argv[2]) == 0 ? 0 : 4;
}
