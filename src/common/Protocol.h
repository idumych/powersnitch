// Messages between powersnitch_server and its clients (the PowerSnitch app,
// pscli). Payloads are JSON strings in the field "json" (see core/Wire.h).
#pragma once

#define kServerSignature	"application/x-vnd.PowerSnitch-server"
#define kAppSignature		"application/x-vnd.PowerSnitch"

enum {
	// client -> server; every request gets a reply with "status" (int32)
	PS_SUBSCRIBE			= 'pSub',	// "messenger": notifications go there
	PS_UNSUBSCRIBE			= 'pUns',	// "messenger"
	PS_GET_STATE			= 'pGst',	// reply PS_STATE
	PS_GET_HISTORY			= 'pGhi',	// reply PS_HISTORY
	PS_RESOLVE				= 'pRes',	// "alert" int64, "allow" bool,
										// "scope" int32 (AlertScope),
										// "lifetime" int32 (AlertLifetime)
	PS_SET_RULES			= 'pSru',	// "json": all rules (Wire::FromRules)
	PS_SET_SETTINGS			= 'pSse',	// "json": settings (SettingsToJson)
	PS_CHOOSE_PROFILE		= 'pPro',	// "profile" string; absent = none
	PS_IMPORT_LSRULES		= 'pImp',	// "content": .lsrules text; rules added
	PS_EXPORT_LSRULES		= 'pExp',	// reply "content"
	PS_ADD_BLOCKLIST		= 'pAbl',	// "url", optional "name"
	PS_REMOVE_BLOCKLIST		= 'pRbl',	// "id"
	PS_ENABLE_BLOCKLIST		= 'pEbl',	// "id", "enabled" bool
	PS_UPDATE_BLOCKLISTS	= 'pUbl',	// download all lists now
	PS_CLEAR_HISTORY		= 'pChi',

	// server -> client
	PS_STATE				= 'pSta',	// "json": {store, alerts, filter,
										// bootId, networks}
	PS_HISTORY				= 'pHis',	// "json": Wire::FromHistory,
										// "version" int64
	PS_ALERTS_CHANGED		= 'pAch',	// "json": Wire::FromAlerts
	PS_RULES_CHANGED		= 'pRch',	// fetch PS_GET_STATE again
	PS_HISTORY_CHANGED		= 'pHch',	// at most once a second
	PS_BLOCKLIST_RESULT		= 'pBlr'	// "id", "error" (absent = success)
};

// "filter" in PS_STATE
enum {
	PS_FILTER_ACTIVE		= 0,	// the kernel hook asks the server
	PS_FILTER_UNAVAILABLE	= 1,	// no connection filter in this kernel
	PS_FILTER_TAKEN			= 2		// another server holds the filter
};
