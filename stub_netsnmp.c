#define _POSIX_C_SOURCE 200809L
#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
	int dummy;
} stub_sess_handle_t;

void init_snmp(const char *type) {
	(void)type;
}

void snmp_shutdown(const char *type) {
	(void)type;
}

void snmp_sess_init(netsnmp_session *session) {
	if (!session) {
		return;
	}
	memset(session, 0, sizeof(*session));
	session->version = SNMP_DEFAULT_VERSION;
	session->retries = SNMP_DEFAULT_RETRIES;
	session->timeout = SNMP_DEFAULT_TIMEOUT;
	session->remote_port = SNMP_DEFAULT_PORT;
}

int generate_Ku(const oid *hashtype, u_int hashtype_len,
		const u_char *P, size_t pplen,
		u_char *Ku, size_t *kulen) {
	(void)hashtype;
	(void)hashtype_len;
	(void)P;
	(void)pplen;
	if (!Ku || !kulen || *kulen == 0) {
		return SNMPERR_GENERR;
	}
	memset(Ku, 0x5A, *kulen);
	return SNMPERR_SUCCESS;
}

netsnmp_session *snmp_open(netsnmp_session *in_session) {
	netsnmp_session *out = calloc(1, sizeof(*out));
	stub_sess_handle_t *handle = calloc(1, sizeof(*handle));
	if (!out || !handle) {
		free(out);
		free(handle);
		return NULL;
	}
	if (in_session) {
		*out = *in_session;
	}
	out->sessid = (long)(intptr_t)handle;
	return out;
}

int snmp_close(netsnmp_session *session) {
	if (!session) {
		return 1;
	}
	free((void *)(intptr_t)session->sessid);
	free(session);
	return 1;
}

int snmp_parse_oid(const char *input, oid *objid, size_t *objidlen) {
	const char *p = input;
	size_t count = 0;

	if (!input || !objid || !objidlen || *objidlen == 0) {
		return 0;
	}
	if (*p == '.') {
		p++;
	}

	while (*p != '\0') {
		if (count >= *objidlen) {
			return 0;
		}
		char *end = NULL;
		unsigned long val = strtoul(p, &end, 10);
		if (end == p || (*end != '.' && *end != '\0')) {
			return 0;
		}
		objid[count++] = (oid)val;
		p = (*end == '.') ? end + 1 : end;
	}

	*objidlen = count;
	return (count > 0) ? 1 : 0;
}

netsnmp_pdu *snmp_pdu_create(int type) {
	netsnmp_pdu *pdu = calloc(1, sizeof(*pdu));
	if (pdu) {
		pdu->command = type;
	}
	return pdu;
}

netsnmp_variable_list *snmp_add_null_var(netsnmp_pdu *pdu,
		const oid *name, size_t name_length) {
	netsnmp_variable_list *var;
	if (!pdu || !name || name_length == 0) {
		return NULL;
	}
	var = calloc(1, sizeof(*var));
	if (!var) {
		return NULL;
	}
	var->name = calloc(name_length, sizeof(oid));
	if (!var->name) {
		free(var);
		return NULL;
	}
	memcpy(var->name, name, name_length * sizeof(oid));
	var->name_length = name_length;
	var->type = ASN_NULL;

	if (!pdu->variables) {
		pdu->variables = var;
	} else {
		netsnmp_variable_list *cur = pdu->variables;
		while (cur->next_variable) {
			cur = cur->next_variable;
		}
		cur->next_variable = var;
	}
	return var;
}

void snmp_free_pdu(netsnmp_pdu *pdu) {
	netsnmp_variable_list *cur;
	if (!pdu) {
		return;
	}
	cur = pdu->variables;
	while (cur) {
		netsnmp_variable_list *next = cur->next_variable;
		free(cur->name);
		free(cur->val.string);
		free(cur);
		cur = next;
	}
	free(pdu);
}

int snmp_synch_response(netsnmp_session *ss, netsnmp_pdu *pdu,
		netsnmp_pdu **response) {
	netsnmp_pdu *resp;
	const char *fake_value = "Stub SNMPv3 OK";

	(void)ss;
	if (!response) {
		snmp_free_pdu(pdu);
		return STAT_ERROR;
	}

	resp = calloc(1, sizeof(*resp));
	if (!resp) {
		snmp_free_pdu(pdu);
		return STAT_ERROR;
	}
	resp->command = SNMP_MSG_RESPONSE;
	resp->errstat = SNMP_ERR_NOERROR;
	resp->errindex = 0;

	for (netsnmp_variable_list *req_var = pdu ? pdu->variables : NULL;
			req_var != NULL;
			req_var = req_var->next_variable) {
		netsnmp_variable_list *v = snmp_add_null_var(resp, req_var->name,
				req_var->name_length);
		if (v) {
			size_t len = strlen(fake_value);
			v->type = ASN_OCTET_STR;
			v->val.string = malloc(len + 1);
			if (v->val.string) {
				memcpy(v->val.string, fake_value, len + 1);
				v->val_len = len;
			}
		}
	}

	snmp_free_pdu(pdu);
	*response = resp;
	return STAT_SUCCESS;
}

int sprint_realloc_variable(u_char **buf, size_t *buf_len, size_t *out_len,
		int allow_realloc, int *buf_overflow,
		const oid *objid, size_t objidlen,
		const netsnmp_variable_list *variable) {
	char oid_str[512] = {0};
	size_t pos = 0;
	char formatted[1024];
	int needed;

	(void)allow_realloc;
	if (!buf || !buf_len || !out_len || !objid || !variable) {
		return 0;
	}

	for (size_t i = 0; i < objidlen && pos < sizeof(oid_str) - 1; i++) {
		pos += (size_t)snprintf(oid_str + pos, sizeof(oid_str) - pos,
				".%lu", (unsigned long)objid[i]);
	}

	if (variable->type == ASN_OCTET_STR && variable->val.string) {
		needed = snprintf(formatted, sizeof(formatted), "%s = STRING: \"%.*s\"",
				oid_str, (int)variable->val_len,
				(const char *)variable->val.string);
	} else {
		needed = snprintf(formatted, sizeof(formatted), "%s = INTEGER: 1",
				oid_str);
	}

	if (needed < 0) {
		return 0;
	}

	if (*buf == NULL || *buf_len < (size_t)needed + 1) {
		size_t new_size = (size_t)needed + 1;
		u_char *tmp = realloc(*buf, new_size);
		if (!tmp) {
			return 0;
		}
		*buf = tmp;
		*buf_len = new_size;
	}

	snprintf((char *)*buf, *buf_len, "%s", formatted);
	*out_len = strlen((char *)*buf);
	if (buf_overflow) {
		*buf_overflow = 0;
	}
	return 1;
}

const char *snmp_errstring(int errstat) {
	return (errstat == SNMP_ERR_NOERROR) ? "No Error" : "Stub Error";
}

void snmp_perror(const char *prog_string) {
	fprintf(stderr, "%s: stub error\n", prog_string ? prog_string : "snmp");
}

void snmp_sess_perror(const char *prog_string, netsnmp_session *ss) {
	(void)ss;
	fprintf(stderr, "%s: stub session error\n",
			prog_string ? prog_string : "snmp_sess");
}
