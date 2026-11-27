// Little Snitch's .lsrules format (JSON) and common blocklist text formats.
// Keys: name, description, rules[action, process, direction, priority,
// disabled, ports, protocol, remote, remote-hosts, remote-domains,
// remote-addresses, notes], denied-remote-domains/-hosts.
#pragma once

#include <string>
#include <unordered_set>
#include <vector>

#include "Model.h"

namespace ps {

namespace LsRules {
	struct Document {
		std::string name;
		std::string description;
		std::vector<Rule> rules;
		// denied domains and hosts of a blocklist, lower case
		std::unordered_set<std::string> denied;
	};

	// .lsrules (JSON) or a text list (hosts format, one domain per line,
	// Adblock "||domain^"). Throws JsonError on broken JSON.
	Document Parse(const std::string& content);
	std::string Export(const std::string& name, const std::vector<Rule>& rules);

	struct Preset {
		const char* name;
		const char* url;
	};
	// freely available, maintained lists
	extern const std::vector<Preset> kPresets;
}

}	// namespace ps
