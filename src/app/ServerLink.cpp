#include "ServerLink.h"

#include <Roster.h>

#include "Protocol.h"
#include "Wire.h"

using namespace ps;

static const bigtime_t kTimeout = 3000000;


bool
ServerLink::Connect(const BMessenger& target)
{
	fServer = BMessenger(kServerSignature);
	if (!fServer.IsValid()) {
		be_roster->Launch(kServerSignature);
		for (int i = 0; i < 20 && !fServer.IsValid(); i++) {
			snooze(100000);
			fServer = BMessenger(kServerSignature);
		}
	}
	if (!fServer.IsValid())
		return false;
	BMessage request(PS_SUBSCRIBE);
	request.AddMessenger("messenger", target);
	return Send(request) == B_OK;
}


void
ServerLink::Disconnect(const BMessenger& target)
{
	if (!fServer.IsValid())
		return;
	BMessage request(PS_UNSUBSCRIBE);
	request.AddMessenger("messenger", target);
	fServer.SendMessage(&request, (BHandler*)NULL, kTimeout);
}


status_t
ServerLink::Send(BMessage& request, BMessage* reply)
{
	BMessage answer;
	if (reply == NULL)
		reply = &answer;
	if (!fServer.IsValid())
		fServer = BMessenger(kServerSignature);
	status_t status = fServer.SendMessage(&request, reply, kTimeout, kTimeout);
	if (status != B_OK)
		return status;
	return reply->GetInt32("status", B_ERROR);
}


bool
ServerLink::ParseState(const char* text, AppState& state)
{
	try {
		Json json = Json::Parse(text);
		Store store;
		store.FromJson(json["store"]);
		state.settings = store.settings;
		state.rules = store.rules;
		state.blocklists = store.blocklists;
		state.alerts = Wire::ToAlerts(json["alerts"]);
		state.filter = (int32)json["filter"].AsNumber(-1);
		state.bootId = json["bootId"].AsText();
		state.networks.clear();
		for (const Json& n : json["networks"].Items())
			state.networks.push_back(ConnectedNetwork{n["id"].AsText(), n["name"].AsText(), true});
		return true;
	} catch (const JsonError&) {
		return false;
	}
}


bool
ServerLink::FetchState(AppState& state)
{
	BMessage request(PS_GET_STATE), reply;
	if (Send(request, &reply) != B_OK) {
		state.filter = -1;
		return false;
	}
	return ParseState(reply.GetString("json", "{}"), state);
}


bool
ServerLink::FetchHistory(std::vector<ConnectionRecord>& history)
{
	BMessage request(PS_GET_HISTORY), reply;
	if (Send(request, &reply) != B_OK)
		return false;
	try {
		history = Wire::ToHistory(Json::Parse(reply.GetString("json", "[]")));
		return true;
	} catch (const JsonError&) {
		return false;
	}
}


status_t
ServerLink::Resolve(int64 alert, bool allow, int32 scope, int32 lifetime)
{
	BMessage request(PS_RESOLVE);
	request.AddInt64("alert", alert);
	request.AddBool("allow", allow);
	request.AddInt32("scope", scope);
	request.AddInt32("lifetime", lifetime);
	return Send(request);
}


status_t
ServerLink::SetRules(const std::vector<Rule>& rules)
{
	BMessage request(PS_SET_RULES);
	request.AddString("json", Wire::FromRules(rules).Write().c_str());
	return Send(request);
}


status_t
ServerLink::SetSettings(const Settings& settings)
{
	BMessage request(PS_SET_SETTINGS);
	request.AddString("json", SettingsToJson(settings).Write().c_str());
	return Send(request);
}


status_t
ServerLink::ChooseProfile(const std::optional<std::string>& profile)
{
	BMessage request(PS_CHOOSE_PROFILE);
	if (profile)
		request.AddString("profile", profile->c_str());
	return Send(request);
}


status_t
ServerLink::Import(const std::string& content, int32* rules, int32* denied)
{
	BMessage request(PS_IMPORT_LSRULES), reply;
	request.AddString("content", content.c_str());
	status_t status = Send(request, &reply);
	*rules = reply.GetInt32("rules", 0);
	*denied = reply.GetInt32("denied", 0);
	return status;
}


status_t
ServerLink::Export(std::string& content)
{
	BMessage request(PS_EXPORT_LSRULES), reply;
	status_t status = Send(request, &reply);
	content = reply.GetString("content", "");
	return status;
}


status_t
ServerLink::AddBlocklist(const std::string& url, const std::string& name)
{
	BMessage request(PS_ADD_BLOCKLIST);
	request.AddString("url", url.c_str());
	if (!name.empty())
		request.AddString("name", name.c_str());
	return Send(request);
}


status_t
ServerLink::RemoveBlocklist(const std::string& id)
{
	BMessage request(PS_REMOVE_BLOCKLIST);
	request.AddString("id", id.c_str());
	return Send(request);
}


status_t
ServerLink::EnableBlocklist(const std::string& id, bool enabled)
{
	BMessage request(PS_ENABLE_BLOCKLIST);
	request.AddString("id", id.c_str());
	request.AddBool("enabled", enabled);
	return Send(request);
}


status_t
ServerLink::UpdateBlocklists()
{
	BMessage request(PS_UPDATE_BLOCKLISTS);
	return Send(request);
}


status_t
ServerLink::ClearHistory()
{
	BMessage request(PS_CLEAR_HISTORY);
	return Send(request);
}
