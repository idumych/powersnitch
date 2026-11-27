#include "App.h"

#include <AboutWindow.h>
#include <Alert.h>
#include <Autolock.h>
#include <Directory.h>
#include <Catalog.h>
#include <File.h>
#include <FindDirectory.h>
#include <LocaleRoster.h>
#include <Path.h>
#include <Roster.h>
#include <Screen.h>

#include <string.h>
#include <strings.h>

#include <algorithm>

#include "AlertWindow.h"
#include "MainWindow.h"
#include "Protocol.h"
#include "SettingsWindow.h"
#include "Wire.h"

#undef B_TRANSLATION_CONTEXT
#define B_TRANSLATION_CONTEXT "App"

using namespace ps;

// open alert windows at once; the rest wait their turn
static const size_t kMaxAlertWindows = 4;


App*
app()
{
	return (App*)be_app;
}


App::App()
	:
	BApplication(kAppSignature),
	fLock("state"),
	fStartHidden(false),
	fToldUnsupported(false)
{
	// the core's texts (rule descriptions, lifetimes) through the catalog
	ps::Translate = [](const char* text) {
		BCatalog* catalog = BLocaleRoster::Default()->GetCatalog();
		return std::string(catalog != NULL ? catalog->GetString(text, "Core") : text);
	};
	_LoadSettings();
}


void
App::ArgvReceived(int32 argc, char** argv)
{
	// started by the server for an alert: only the alert window
	for (int32 i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--alerts") == 0)
			fStartHidden = true;
	}
}


void
App::ReadyToRun()
{
	MainWindow* window = new MainWindow();
	fMainWindow = BMessenger(window);
	// a server that starts again (launch_daemon, an update) knows nothing of
	// this app: subscribe again then
	be_roster->StartWatching(BMessenger(this), B_REQUEST_LAUNCHED | B_REQUEST_QUIT);
	if (!fLink.Connect(BMessenger(this)))
		fprintf(stderr, "powersnitch_server isn't running\n");
	_Refresh();
	// started by the server for an alert: only the alert windows; a BWindow
	// stays hidden until its first Show()
	if (!fStartHidden || State().alerts.empty())
		window->Show();
}


bool
App::QuitRequested()
{
	// the windows record their frames as they quit: save after them
	if (!BApplication::QuitRequested())
		return false;
	be_roster->StopWatching(BMessenger(this));
	fLink.Disconnect(BMessenger(this));
	_SaveSettings();
	return true;
}


void
App::AboutRequested()
{
	BAboutWindow* about = new BAboutWindow("PowerSnitch", kAppSignature);
	about->AddDescription(B_TRANSLATE("An application firewall for Renku OS: it "
		"shows which program wants to connect where, holds the connection and "
		"lets you allow or deny it. A native port of SnitchBox."));
	about->AddCopyright(2026, "PowerSnitch contributors");
	about->AddText(B_TRANSLATE("Based on SnitchBox by MatzeRunner8 (MIT)."));
	about->Show();
}


AppState
App::State()
{
	BAutolock _(fLock);
	return fState;
}


status_t
App::SetRules(const std::vector<Rule>& rules)
{
	if (State().filter == -1)
		return B_NOT_ALLOWED;
	status_t status = fLink.SetRules(rules);
	if (status == B_OK) {
		BAutolock _(fLock);
		fState.rules = rules;
	}
	return status;
}


status_t
App::SetSettings(const Settings& settings)
{
	if (State().filter == -1)
		return B_NOT_ALLOWED;
	status_t status = fLink.SetSettings(settings);
	if (status == B_OK) {
		BAutolock _(fLock);
		fState.settings = settings;
	}
	return status;
}


void
App::_Refresh()
{
	AppState state;
	const bool fetched = fLink.FetchState(state);
	{
		BAutolock _(fLock);
		if (!fetched) {
			// keep what we knew (an empty state sent back would wipe the
			// server's rules); nobody answers the alerts now
			state = fState;
			state.filter = -1;
			state.alerts.clear();
		}
		fState = state;
	}
	_UpdateAlerts(state.alerts);
	_Broadcast(kMsgStateChanged);

	// the server found no connection filter in the kernel: say so, once
	if (state.filter == PS_FILTER_UNAVAILABLE && !fToldUnsupported) {
		fToldUnsupported = true;
		BAlert* alert = new BAlert(B_TRANSLATE("Not supported"),
			B_TRANSLATE("PowerSnitch isn't supported on this system.\n\n"
				"It needs a connection filter in Renku OS's network stack to "
				"hold and block connections, and this system doesn't have it "
				"yet (RenkuOS/Source pull request #678). Until it does, "
				"nothing is filtered."),
			B_TRANSLATE("Bummer"), NULL, NULL, B_WIDTH_AS_USUAL, B_STOP_ALERT);
		alert->SetShortcut(0, B_ESCAPE);
		alert->Go(NULL);
	}
}


void
App::_Broadcast(uint32 what)
{
	BMessage message(what);
	fMainWindow.SendMessage(&message);
	fSettingsWindow.SendMessage(&message);
	for (const auto& entry : fAlertWindows)
		entry.second.SendMessage(&message);
}


void
App::_UpdateAlerts(const std::vector<PendingAlert>& alerts)
{
	// close windows of alerts that were answered elsewhere (a rule, the
	// kernel's timeout)
	for (auto it = fAlertWindows.begin(); it != fAlertWindows.end();) {
		bool open = false;
		for (const PendingAlert& a : alerts)
			open |= a.id == it->first;
		if (!open) {
			it->second.SendMessage(AlertWindow::kMsgAnsweredElsewhere);
			it = fAlertWindows.erase(it);
		} else
			++it;
	}
	for (const PendingAlert& a : alerts) {
		if (fAlertWindows.size() >= kMaxAlertWindows)
			break;
		if (fAlertWindows.count(a.id) > 0)
			continue;
		AlertWindow* window = new AlertWindow(a, (int32)fAlertWindows.size());
		fAlertWindows[a.id] = BMessenger(window);
		window->Show();
	}
}


void
App::MessageReceived(BMessage* message)
{
	switch (message->what) {
		case PS_ALERTS_CHANGED:
		{
			std::vector<PendingAlert> alerts;
			try {
				alerts = Wire::ToAlerts(Json::Parse(message->GetString("json", "[]")));
			} catch (const JsonError&) {
				return;
			}
			{
				BAutolock _(fLock);
				fState.alerts = alerts;
			}
			_UpdateAlerts(alerts);
			// the main window lists them, alert windows count the waiting
			_Broadcast(kMsgStateChanged);
			return;
		}
		case PS_RULES_CHANGED:
			_Refresh();
			return;
		case B_SOME_APP_LAUNCHED:
		case B_SOME_APP_QUIT:
		{
			const char* signature;
			if (message->FindString("be:signature", &signature) != B_OK
				|| strcasecmp(signature, kServerSignature) != 0)
				return;
			// started: subscribe to the new one; quit: show that nothing is
			// filtered and close the alerts (nobody will answer them)
			// a new server numbers its alerts from 1 again: an old window
			// must not answer a new alert with the same id
			_UpdateAlerts({});
			if (message->what == B_SOME_APP_LAUNCHED)
				fLink.Connect(BMessenger(this));
			_Refresh();
			return;
		}
		case PS_HISTORY_CHANGED:
			fMainWindow.SendMessage(kMsgHistoryChanged);
			return;
		case PS_BLOCKLIST_RESULT:
			_Refresh();
			{
				BMessage result(*message);
				result.what = kMsgBlocklistResult;
				fMainWindow.SendMessage(&result);
			}
			return;
		case kMsgAlertClosed:
		{
			const int64 id = message->GetInt64("alert", -1);
			fAlertWindows.erase(id);
			// answered: don't open it again before the server's update comes
			{
				BAutolock _(fLock);
				fState.alerts.erase(std::remove_if(fState.alerts.begin(),
					fState.alerts.end(), [id](const PendingAlert& a) {
						return a.id == id;
					}), fState.alerts.end());
			}
			_UpdateAlerts(State().alerts);
			// started only for alerts, and they are all answered
			if (fAlertWindows.empty()) {
				if (BWindow* main = _LockWindow(fMainWindow)) {
					const bool hidden = main->IsHidden();
					main->Unlock();
					if (hidden && !fSettingsWindow.IsValid())
						PostMessage(B_QUIT_REQUESTED);
				}
			}
			return;
		}
		case kMsgShowSettings:
			if (BWindow* settings = _LockWindow(fSettingsWindow)) {
				settings->Activate();
				settings->Unlock();
			} else {
				SettingsWindow* window = new SettingsWindow();
				fSettingsWindow = BMessenger(window);
				window->Show();
			}
			return;
		case B_SILENT_RELAUNCH:
			// started again (Deskbar) while running for alerts only
			if (BWindow* main = _LockWindow(fMainWindow)) {
				if (main->IsHidden())
					main->Show();
				main->Activate();
				main->Unlock();
				// hidden, it skipped the history
				fMainWindow.SendMessage(kMsgStateChanged);
			}
			return;
	}
	BApplication::MessageReceived(message);
}


/*!	The window behind \a messenger, locked, or NULL if it is gone.
*/
BWindow*
App::_LockWindow(const BMessenger& messenger)
{
	if (!messenger.LockTarget())
		return NULL;
	BLooper* looper;
	messenger.Target(&looper);
	return (BWindow*)looper;
}


//	#pragma mark - settings (window frames)


static BPath
settings_path()
{
	BPath path;
	find_directory(B_USER_SETTINGS_DIRECTORY, &path, true);
	path.Append("PowerSnitch");
	create_directory(path.Path(), 0700);
	path.Append("app_settings");
	return path;
}


void
App::_LoadSettings()
{
	BFile file(settings_path().Path(), B_READ_ONLY);
	if (file.InitCheck() == B_OK)
		fSettings.Unflatten(&file);
}


void
App::_SaveSettings()
{
	BFile file(settings_path().Path(), B_WRITE_ONLY | B_CREATE_FILE | B_ERASE_FILE);
	if (file.InitCheck() == B_OK)
		fSettings.Flatten(&file);
}


BRect
App::Frame(const char* name)
{
	BAutolock _(fLock);
	BRect frame;
	if (fSettings.FindRect(name, &frame) != B_OK)
		return BRect();
	// still on the screen?
	BRect screen = BScreen().Frame();
	if (!screen.Intersects(frame))
		return BRect();
	return frame;
}


void
App::SetFrame(const char* name, BRect frame)
{
	BAutolock _(fLock);
	fSettings.RemoveName(name);
	fSettings.AddRect(name, frame);
}


int
main()
{
	App application;
	application.Run();
	return 0;
}
