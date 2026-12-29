// powersnitch_server: connects the kernel's connection policy to the engine,
// keeps the configuration, and serves the PowerSnitch app.
#pragma once

#include <Application.h>
#include <Messenger.h>

#include <atomic>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "Engine.h"
#include "KernelFilter.h"
#include "Model.h"
#include "Profiles.h"
#include "SystemInfo.h"

class BMessageRunner;

class Server : public BApplication {
public:
	Server();
	~Server();

	void ReadyToRun() override;
	void MessageReceived(BMessage* message) override;
	bool QuitRequested() override;

private:
	void _StartEngine();
	void _OnQuestion(const net_policy_question& question);
	void _OnDns(const net_policy_dns& dns, const uint8* data, size_t length);
	void _RulesApplied(std::shared_ptr<const ps::RuleSet> before,
		std::shared_ptr<const ps::RuleSet> after);

	void _Tick();
	void _CheckDnsServers(bool force);
	void _WatchNetworks();
	void _UpdateBlocklist(const std::string& id);
	void _StopDownloads();
	void _UpdateDueBlocklists();

	void _Reply(BMessage* request, status_t status, BMessage* reply = NULL);
	BMessage _State();
	void _Broadcast(BMessage* message);
	void _BroadcastAlerts();

	ps::Store fStore;
	std::unique_ptr<ps::Engine> fEngine;
	KernelFilter fFilter;
	int32 fFilterStatus;
	std::string fBootId;

	std::mutex fLock;	// guards the members below
	std::set<BMessenger> fSubscribers;
	// programs the server runs itself (blocklist downloads): always allowed
	std::set<team_id> fHelpers;
	std::set<std::string> fUpdating;	// blocklist ids being downloaded
	// joined on quit; shortcut: finished ones are only joined then (one per
	// list and day), join them as they end if the server runs for months
	std::vector<std::thread> fDownloads;
	bool fStopping;
	std::vector<ps::ConnectedNetwork> fNetworks;

	BMessageRunner* fTicker;
	int64 fTicks;
	time_t fDnsChanged;
	bool fDnsRecheck;
	int64 fHistoryVersion;
	// a kMsgAlertsChanged is queued: bursts send one update
	std::atomic<bool> fAlertsPending;

	ps::StableNetworks fStable;
	int64 fPlaceMissingSince;
	int64 fLastWatch;
};
