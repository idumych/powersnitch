// JSON forms of what the server and the app exchange (alerts, Monitor rows,
// state). Enums travel as numbers: this is a protocol between our own
// programs, not a file format.
#pragma once

#include <vector>

#include "Engine.h"
#include "Json.h"
#include "Model.h"

namespace ps {

namespace Wire {
	Json FromConnection(const Connection& c);
	Connection ToConnection(const Json& j);

	Json FromAlerts(const std::vector<PendingAlert>& alerts);
	std::vector<PendingAlert> ToAlerts(const Json& j);

	Json FromHistory(const std::vector<ConnectionRecord>& records);
	std::vector<ConnectionRecord> ToHistory(const Json& j);

	Json FromRules(const std::vector<Rule>& rules);
	std::vector<Rule> ToRules(const Json& j);
}

}	// namespace ps
