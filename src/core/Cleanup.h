// Keeps the rule list small without changing any decision: rules of the same
// kind (only other remotes) merge into one, and rules a broader rule makes
// redundant go.
#pragma once

#include <set>
#include <string>
#include <vector>

#include "Model.h"

namespace ps {

struct CleanupPlan {
	std::vector<Rule> rules;	// the cleaned list (copies, ids kept)
	int before = 0;
	int generalized = 0;
	int vanished = 0;
	int redundant = 0;
	int mergedFrom = 0;
	int mergedInto = 0;

	bool Empty() const
	{
		return generalized + vanished + redundant + mergedFrom == 0;
	}
};

namespace RuleCleanup {
	// Can two rules become one with both remote lists? Only when they differ
	// in the hosts, domains or addresses alone.
	bool Mergeable(const Rule& a, const Rule& b);
	// a copy of a (same id) with the remotes of both
	Rule Merge(const Rule& a, const Rule& b);
	// Does w make n redundant: same action, covers at least the same
	// connections, lives at least as long, and no rule with the opposite
	// action can take n's place once it is gone.
	bool MakesRedundant(const Rule& w, const Rule& n, const std::vector<Rule>& all);
	// Takes in a new rule: merges it into a matching one if there is one,
	// then drops rules the standing rule makes redundant. Returns the
	// standing rule.
	Rule Absorb(std::vector<Rule>& rules, const Rule& added);
	// Plan for cleaning the whole list: generalise temporary-folder programs,
	// drop rules for programs that are gone (vanished: full paths), drop
	// redundant rules, merge rules of the same kind. Factory rules stay.
	CleanupPlan Plan(const std::vector<Rule>& rules,
		const std::set<std::string>& vanished);
}

}	// namespace ps
