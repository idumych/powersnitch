#include "Profiles.h"

#include <algorithm>
#include <set>

namespace ps {

typedef std::vector<ConnectedNetwork> Networks;
typedef std::vector<std::string> Ids;


static bool
contains(const Ids& list, const std::string& id)
{
	return std::find(list.begin(), list.end(), id) != list.end();
}


static bool
is_connected(const Networks& connected, const std::string& id)
{
	for (const ConnectedNetwork& c : connected) {
		if (EqualsIgnoreCase(c.id, id))
			return true;
	}
	return false;
}


std::pair<Networks, std::optional<int64_t>>
StableNetworks::Update(const Networks& connected, int64_t nowMs)
{
	for (auto it = fFirstSeen.begin(); it != fFirstSeen.end();) {
		if (!is_connected(connected, it->first))
			it = fFirstSeen.erase(it);
		else
			++it;
	}
	Networks stable;
	std::optional<int64_t> next;
	for (const ConnectedNetwork& net : connected) {
		const std::string key = ToLower(net.id);
		auto found = fFirstSeen.find(key);
		if (found == fFirstSeen.end())
			found = fFirstSeen.emplace(key, nowMs).first;
		const int64_t wait = found->second + (net.known ? kAfterMs : kAfterUnknownMs)
			- nowMs;
		if (wait <= 0)
			stable.push_back(net);
		else
			next = std::min(next.value_or(INT64_MAX), wait);
	}
	return {stable, next};
}


namespace NetworkProfiles {

const int64_t kPlaceGraceMs = 60000;
static const size_t kMaxExtras = 32;

namespace {

struct Decision {
	ProfileChoice choice;
	// lower-case id of the deciding bound network (empty: none, then the
	// profile for other networks applies)
	std::optional<std::string> decider;
	// lower-case ids of all networks that count (without "don't switch")
	Ids relevant;
};


Decision
decide(const Networks& connected, const Settings& s)
{
	Decision d;
	if (connected.empty())
		return d;
	auto exists = [&](const std::optional<std::string>& profile) {
		return !profile || s.HasProfile(*profile);
	};
	auto is = [](const ConnectedNetwork& net, const NetworkProfile& b) {
		return EqualsIgnoreCase(net.id, b.networkId);
	};
	Networks relevant;
	for (const ConnectedNetwork& net : connected) {
		bool noSwitch = false;
		for (const NetworkProfile& b : s.networkProfiles)
			noSwitch |= b.noSwitch && is(net, b);
		if (!noSwitch)
			relevant.push_back(net);
	}
	for (const ConnectedNetwork& net : relevant) {
		std::string id = ToLower(net.id);
		if (!contains(d.relevant, id))
			d.relevant.push_back(id);
	}
	if (relevant.empty()) {
		d.choice.network = connected[0].name;
		return d;
	}
	for (const NetworkProfile& binding : s.networkProfiles) {
		if (binding.noSwitch || !exists(binding.profile))
			continue;
		for (const ConnectedNetwork& net : relevant) {
			if (is(net, binding)) {
				d.choice = ProfileChoice{true, binding.profile, net.name};
				d.decider = ToLower(net.id);
				return d;
			}
		}
	}
	if (s.switchOnUnknownNetwork && exists(s.unknownNetworkProfile))
		d.choice = ProfileChoice{true, s.unknownNetworkProfile, relevant[0].name};
	return d;
}


Ids
others(const Decision& d, const Ids& place)
{
	Ids list;
	for (const std::string& id : d.relevant) {
		if (!contains(place, id) && list.size() < kMaxExtras)
			list.push_back(id);
	}
	return list;
}


Networks
here(const Networks& connected, const Settings& s)
{
	if (!HasRelevant(connected, s) || PlaceConnected(connected, s))
		return connected;
	Networks list = connected;
	for (const std::string& id : s.networkPlace) {
		if (!is_connected(connected, id))
			list.push_back(ConnectedNetwork{id, id, true});
	}
	return list;
}


// Remembers the connected networks as known without changing the profile:
// place = the deciding bound network, else the place unchanged while one of
// its networks still counts, else empty; the rest become extras.
void
settle(const Networks& connected, Settings& s)
{
	Decision d = decide(connected, s);
	if (d.relevant.empty())
		return;
	Ids place;
	if (d.decider)
		place = {*d.decider};
	else {
		bool any = false;
		for (const std::string& id : s.networkPlace)
			any |= contains(d.relevant, id);
		if (any)
			place = s.networkPlace;
	}
	s.networkPlace = place;
	s.networkExtras = others(d, place);
}

}	// namespace


ProfileChoice
Choose(const Networks& connected, const Settings& s)
{
	return decide(connected, s).choice;
}


/*	Network change: remembered are the "place" (the networks that decided the
	last change) and the networks that only came along afterwards (extras,
	such as a VPN). It is a change when a newly connected network decides (it
	is bound and has precedence), when a new network comes while none of the
	place is connected (for a place of several unbound networks: no longer
	all of them), or when the place has been missing for longer than
	kPlaceGraceMs (placeGone) while other networks are connected. Networks
	that drop out briefly and "don't switch" networks never trigger anything;
	when only those stay connected for long, the place is forgotten (without
	switching) so that the return counts again. Only newly appeared networks
	or the deciding bound one become the place, never ones connected before
	(such as a virtual adapter).
*/
std::optional<PlaceChange>
Observe(const Networks& connected, const Settings& s, bool placeGone)
{
	Decision d = decide(connected, s);
	const Ids& place = s.networkPlace;
	const Ids& extras = s.networkExtras;
	if (d.relevant.empty()) {
		if (placeGone && !connected.empty() && (!place.empty() || !extras.empty()))
			return PlaceChange{false, {}, {}};
		return std::nullopt;
	}
	bool placeConnected = false;
	for (const std::string& id : place)
		placeConnected |= contains(d.relevant, id);
	// only members that are really disconnected count as missing
	bool placePartlyMissing = false;
	if (!d.decider) {
		for (const std::string& id : place)
			placePartlyMissing |= !is_connected(connected, id);
	}
	Ids fresh;
	for (const std::string& id : d.relevant) {
		if (!contains(place, id) && !contains(extras, id))
			fresh.push_back(id);
	}
	const bool deciderIsNew = d.decider && contains(fresh, *d.decider);
	if (deciderIsNew || (!fresh.empty() && (!placeConnected || placePartlyMissing))
		|| (!place.empty() && !placeConnected && placeGone)) {
		Ids newPlace = d.decider ? Ids{*d.decider} : fresh;
		return PlaceChange{true, newPlace, others(d, newPlace)};
	}
	// No change. When a network of the place now decides by a binding, the
	// others no longer belong to the place.
	if (d.decider && contains(place, *d.decider) && place.size() > 1)
		return PlaceChange{false, {*d.decider}, others(d, {*d.decider})};
	// Remember networks that came along, forget ones no longer connected (the
	// place stays until a change); in the "on the go" state (empty place)
	// only after the grace period, else a Wi-Fi network would count as new
	// on its return after a brief dropout.
	Ids newExtras;
	for (const std::string& id : extras) {
		if ((place.empty() && !placeGone) || contains(d.relevant, id))
			newExtras.push_back(id);
	}
	for (const std::string& id : fresh)
		newExtras.push_back(id);
	if (newExtras.size() > kMaxExtras)
		newExtras.resize(kMaxExtras);
	if (newExtras == extras)
		return std::nullopt;
	return PlaceChange{false, place, newExtras};
}


bool
PlaceConnected(const Networks& connected, const Settings& s)
{
	if (connected.empty())
		return true;
	Ids relevant = decide(connected, s).relevant;
	if (relevant.empty())
		return s.networkPlace.empty() && s.networkExtras.empty();
	if (s.networkPlace.empty()) {
		for (const std::string& id : s.networkExtras) {
			if (!contains(relevant, id))
				return false;
		}
		return true;
	}
	for (const std::string& id : s.networkPlace) {
		if (contains(relevant, id))
			return true;
	}
	return false;
}


ProfileChoice
ChooseHere(const Networks& connected, const Settings& s)
{
	return Choose(here(connected, s), s);
}


bool
HasRelevant(const Networks& connected, const Settings& s)
{
	return !decide(connected, s).relevant.empty();
}


void
ChooseByHand(const Networks& connected, Settings& s,
	const std::optional<std::string>& profile)
{
	s.activeProfile = profile;
	if (PlaceConnected(connected, s))
		return;
	s.networkPlace.clear();
	Ids relevant = decide(connected, s).relevant;
	if (relevant.size() > kMaxExtras)
		relevant.resize(kMaxExtras);
	s.networkExtras = relevant;
}


void
Forget(Settings& s)
{
	s.networkPlace.clear();
	s.networkExtras.clear();
}


bool
ChangeBindings(const Networks& connected, Settings& s,
	const std::function<void(Settings&)>& change)
{
	// the remembered state as networks (place and extras)
	Networks remembered;
	std::set<std::string> seen;
	for (const Ids* list : {&s.networkPlace, &s.networkExtras}) {
		for (const std::string& id : *list) {
			if (seen.insert(id).second)
				remembered.push_back(ConnectedNetwork{id, id, true});
		}
	}
	// While the place is missing (the grace period runs) it counts as still
	// there; with a change pending or the place missing, the remembered state
	// isn't brought along.
	const bool placeMissing = HasRelevant(connected, s)
		&& !PlaceConnected(connected, s);
	const Networks hereNow = here(connected, s);
	const ProfileChoice beforeHere = Choose(hereNow, s);
	const ProfileChoice beforeRemembered = Choose(remembered, s);
	std::optional<PlaceChange> pending = Observe(connected, s, false);
	const bool inSync = !placeMissing && !(pending && pending->changed);
	change(s);
	if (!HasRelevant(connected, s)) {
		if (Choose(remembered, s) != beforeRemembered)
			Forget(s);
		return false;
	}
	if (inSync)
		settle(connected, s);
	if (placeMissing) {
		Decision d = decide(hereNow, s);
		if (d.decider && !contains(s.networkPlace, *d.decider)
			&& is_connected(connected, *d.decider)) {
			// a connected network outside the missing place now decides: it
			// is the place (like a newly connected deciding network)
			const std::string decider = *d.decider;
			s.networkPlace = {decider};
			Ids extras;
			for (const std::string& id : decide(connected, s).relevant) {
				if (id != decider && extras.size() < kMaxExtras)
					extras.push_back(id);
			}
			s.networkExtras = extras;
		}
	}
	if (!placeMissing && s.networkPlace.size() > 1) {
		// A place of several networks: a member that was just disconnected
		// and is now bound no longer belongs to it; its return is then a new
		// deciding network and switches.
		auto bound = [&](const std::string& id) {
			for (const NetworkProfile& b : s.networkProfiles) {
				if (!b.noSwitch && (!b.profile || s.HasProfile(*b.profile))
					&& EqualsIgnoreCase(b.networkId, id))
					return true;
			}
			return false;
		};
		Ids leave;
		for (const std::string& id : s.networkPlace) {
			if (!is_connected(connected, id) && bound(id))
				leave.push_back(id);
		}
		if (!leave.empty() && leave.size() < s.networkPlace.size()) {
			Ids kept;
			for (const std::string& id : s.networkPlace) {
				if (!contains(leave, id))
					kept.push_back(id);
			}
			s.networkPlace = kept;
		}
	}
	const ProfileChoice after = Choose(hereNow, s);
	if (!after.doSwitch || (beforeHere.doSwitch && beforeHere.profile == after.profile)
		|| s.activeProfile == after.profile)
		return false;
	s.activeProfile = after.profile;
	return true;
}


void
SetBinding(Settings& s, const std::string& networkId,
	const std::optional<NetworkProfile>& binding)
{
	auto same = [&](const NetworkProfile& b) {
		return EqualsIgnoreCase(b.networkId, networkId);
	};
	auto& list = s.networkProfiles;
	auto found = std::find_if(list.begin(), list.end(), same);
	if (!binding) {
		list.erase(std::remove_if(list.begin(), list.end(), same), list.end());
	} else if (found == list.end())
		list.push_back(*binding);
	else {
		const size_t i = found - list.begin();
		list[i] = *binding;
		// duplicate entries (a hand-edited file)
		for (size_t j = list.size() - 1; j > i; j--) {
			if (same(list[j]))
				list.erase(list.begin() + j);
		}
	}
}

}	// namespace NetworkProfiles

}	// namespace ps
