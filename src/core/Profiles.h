// Switching the active profile by network.
#pragma once

#include <map>
#include <optional>
#include <string>
#include <vector>

#include "Model.h"

namespace ps {

// A network that is connected right now. known: already identified (not a
// transitional network while connecting).
struct ConnectedNetwork {
	std::string id;
	std::string name;
	bool known = true;
};

// Only networks that have been connected for a while count; a network that
// isn't identified yet must stay longer.
class StableNetworks {
public:
	static const int64_t kAfterMs = 5000;
	static const int64_t kAfterUnknownMs = 90000;

	// New state of the connected networks (nowMs: running milliseconds).
	// Returns those connected for at least kAfterMs (unknown ones:
	// kAfterUnknownMs) without interruption, and when the next one will be
	// (milliseconds from now; empty if none).
	std::pair<std::vector<ConnectedNetwork>, std::optional<int64_t>> Update(
		const std::vector<ConnectedNetwork>& connected, int64_t nowMs);

private:
	std::map<std::string, int64_t> fFirstSeen;	// lower-case ids
};

struct ProfileChoice {
	bool doSwitch = false;
	std::optional<std::string> profile;	// empty = "No profile"
	std::string network;					// the network that decided

	bool operator==(const ProfileChoice& o) const
	{
		return doSwitch == o.doSwitch && profile == o.profile
			&& network == o.network;
	}
	bool operator!=(const ProfileChoice& o) const { return !(*this == o); }
};

struct PlaceChange {
	bool changed = false;	// determine the profile anew
	std::vector<std::string> place;
	std::vector<std::string> extras;
};

namespace NetworkProfiles {
	// Networks with "don't switch" don't count at all; otherwise the first
	// matching binding wins (in the order they were made), then the profile
	// for other networks. Bindings to deleted profiles don't count.
	ProfileChoice Choose(const std::vector<ConnectedNetwork>& connected,
		const Settings& s);
	// How long the deciding network may be missing while others stay
	// connected before that counts as a change.
	extern const int64_t kPlaceGraceMs;
	// Detects a network change (see the comment in Profiles.cpp). Empty
	// optional if nothing changes.
	std::optional<PlaceChange> Observe(const std::vector<ConnectedNetwork>& connected,
		const Settings& s, bool placeGone);
	bool PlaceConnected(const std::vector<ConnectedNetwork>& connected,
		const Settings& s);
	ProfileChoice ChooseHere(const std::vector<ConnectedNetwork>& connected,
		const Settings& s);
	bool HasRelevant(const std::vector<ConnectedNetwork>& connected,
		const Settings& s);
	void ChooseByHand(const std::vector<ConnectedNetwork>& connected, Settings& s,
		const std::optional<std::string>& profile);
	void Forget(Settings& s);
	// Changes the bindings and switches the active profile only if that
	// changes the result for the connected networks. True if it switched.
	bool ChangeBindings(const std::vector<ConnectedNetwork>& connected,
		Settings& s, const std::function<void(Settings&)>& change);
	// Sets a network's binding without moving it in the list; an empty
	// optional removes it ("Like other networks").
	void SetBinding(Settings& s, const std::string& networkId,
		const std::optional<NetworkProfile>& binding);
}

}	// namespace ps
