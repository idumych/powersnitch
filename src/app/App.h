// The PowerSnitch app: the main window, alert windows and settings, all
// showing the state powersnitch_server reports.
#pragma once

#include <Application.h>
#include <Locker.h>
#include <Messenger.h>
#include <Rect.h>
#include <Window.h>

#include <map>

#include "ServerLink.h"

enum {
	kMsgStateChanged	= 'stch',	// to windows: read App::State() again
	kMsgHistoryChanged	= 'hich',	// to the main window
	kMsgBlocklistResult	= 'blrs',	// to the main window ("id", "error")
	kMsgShowSettings	= 'shst',
	kMsgAlertClosed		= 'alcl'	// "alert" int64
};

class App : public BApplication {
public:
	App();

	void ReadyToRun() override;
	void ArgvReceived(int32 argc, char** argv) override;
	void MessageReceived(BMessage* message) override;
	bool QuitRequested() override;
	void AboutRequested() override;

	// copies, safe from any thread
	AppState State();
	ServerLink& Link() { return fLink; }
	// Send all rules or settings, built on State(): refused without a server
	// (State() may be stale then); on success State() has them at once, so
	// the next change builds on this one.
	status_t SetRules(const std::vector<ps::Rule>& rules);
	status_t SetSettings(const ps::Settings& settings);

	// window frames kept across runs (empty rect: none yet)
	BRect Frame(const char* name);
	void SetFrame(const char* name, BRect frame);

private:
	void _Refresh();
	void _UpdateAlerts(const std::vector<ps::PendingAlert>& alerts);
	void _Broadcast(uint32 what);
	static BWindow* _LockWindow(const BMessenger& messenger);
	void _LoadSettings();
	void _SaveSettings();

	ServerLink fLink;
	BLocker fLock;
	AppState fState;
	// messengers, not pointers: a window deletes itself when it quits
	BMessenger fMainWindow;
	BMessenger fSettingsWindow;
	std::map<int64, BMessenger> fAlertWindows;
	BMessage fSettings;
	bool fStartHidden;
	bool fToldUnsupported;	// the "not supported" alert was shown
};

App* app();
