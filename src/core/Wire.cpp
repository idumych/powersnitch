#include "Wire.h"

namespace ps {

namespace Wire {

Json
FromConnection(const Connection& c)
{
	Json j = Json::MakeObject();
	j.Set("path", c.processPath);
	j.Set("team", (int)c.team);
	j.Set("dir", (int)c.direction);
	j.Set("proto", (int)c.protocol);
	j.Set("remote", c.remote.ToString());
	j.Set("port", (int)c.port);
	Json names = Json::MakeArray();
	for (const std::string& n : c.hostnames)
		names.Append(n);
	j.Set("names", names);
	return j;
}


Connection
ToConnection(const Json& j)
{
	Connection c;
	c.processPath = j["path"].AsText();
	c.team = (int32_t)j["team"].AsNumber();
	c.direction = (Direction)(int)j["dir"].AsNumber();
	c.protocol = (Proto)(int)j["proto"].AsNumber();
	IpKey::Parse(j["remote"].AsText(), c.remote);
	c.port = (uint16_t)j["port"].AsNumber();
	c.hostnames = j["names"].Strings();
	return c;
}


Json
FromAlerts(const std::vector<PendingAlert>& alerts)
{
	Json list = Json::MakeArray();
	for (const PendingAlert& a : alerts) {
		Json j = Json::MakeObject();
		j.Set("id", (long long)a.id);
		j.Set("created", (long long)a.created);
		j.Set("waiting", (int)a.requests.size());
		j.Set("connection", FromConnection(a.connection));
		list.Append(j);
	}
	return list;
}


std::vector<PendingAlert>
ToAlerts(const Json& j)
{
	std::vector<PendingAlert> alerts;
	for (const Json& item : j.Items()) {
		PendingAlert a;
		a.id = (int64_t)item["id"].AsNumber();
		a.created = (Time)item["created"].AsNumber();
		// only the number of waiting requests travels
		a.requests.resize((size_t)item["waiting"].AsNumber());
		a.connection = ToConnection(item["connection"]);
		alerts.push_back(a);
	}
	return alerts;
}


Json
FromHistory(const std::vector<ConnectionRecord>& records)
{
	Json list = Json::MakeArray();
	for (const ConnectionRecord& r : records) {
		Json j = Json::MakeObject();
		j.Set("host", r.host);
		j.Set("lastSeen", (long long)r.lastSeen);
		j.Set("count", r.count);
		// 1 allowed, 0 denied, -1 none
		j.Set("allowed", r.allowed ? (*r.allowed ? 1 : 0) : -1);
		j.Set("pending", r.pending);
		j.Set("reason", r.reason);
		j.Set("connection", FromConnection(r.connection));
		list.Append(j);
	}
	return list;
}


std::vector<ConnectionRecord>
ToHistory(const Json& j)
{
	std::vector<ConnectionRecord> records;
	for (const Json& item : j.Items()) {
		ConnectionRecord r;
		r.connection = ToConnection(item["connection"]);
		r.processPath = r.connection.processPath;
		r.remote = r.connection.remote;
		r.port = r.connection.port;
		r.protocol = r.connection.protocol;
		r.direction = r.connection.direction;
		r.host = item["host"].AsText();
		r.lastSeen = (Time)item["lastSeen"].AsNumber();
		r.count = (int)item["count"].AsNumber();
		const int allowed = (int)item["allowed"].AsNumber(-1);
		if (allowed >= 0)
			r.allowed = allowed == 1;
		r.pending = item["pending"].AsBool();
		r.reason = item["reason"].AsText();
		records.push_back(r);
	}
	return records;
}


Json
FromRules(const std::vector<Rule>& rules)
{
	Json list = Json::MakeArray();
	for (const Rule& r : rules)
		list.Append(r.ToJson());
	return list;
}


std::vector<Rule>
ToRules(const Json& j)
{
	std::vector<Rule> rules;
	for (const Json& item : j.Items()) {
		Rule r;
		if (Rule::FromJson(item, r))
			rules.push_back(r);
	}
	return rules;
}

}	// namespace Wire

}	// namespace ps
