// The main window: filter, mode and profile on top; rules, Network Monitor
// and blocklists in tabs (SnitchBox's MainWindow; its settings tab is the
// Settings window here).
#pragma once

#include <GroupView.h>
#include <Window.h>

#include <string>
#include <vector>

#include "Engine.h"
#include "ServerLink.h"

class BButton;
class BCheckBox;
class BColumnListView;
class BListView;
class BMenuField;
class BMenuItem;
class BStringView;
class BTabView;
class BTextControl;

class RulesView : public BGroupView {
public:
	RulesView();
	void Update(const AppState& state);
	void MessageReceived(BMessage* message) override;
	void AttachedToWindow() override;

	// the selected rule's id, or ""
	std::string SelectedId();
	void NewRule();
	void EditSelected();
	void DeleteSelected();
	void ToggleSelected();
	void CleanUp();
	void Import();
	void Export();

private:
	void _Fill();
	void _UpdateButtons();

	AppState fState;
	BTextControl* fSearch;
	BColumnListView* fList;
	BButton* fEdit;
	BButton* fDelete;
	BButton* fToggle;
	class BFilePanel* fImportPanel;
	class BFilePanel* fExportPanel;
};

class MonitorView : public BGroupView {
public:
	MonitorView();
	void Update(const AppState& state);
	void UpdateHistory();
	void MessageReceived(BMessage* message) override;
	void AttachedToWindow() override;
	void Show() override;

private:
	void _FillPrograms();
	void _FillConnections();
	void _CreateRule(bool allow);

	std::vector<ps::ConnectionRecord> fHistory;
	std::string fProgram;	// selected program, "" = all
	BListView* fPrograms;
	BColumnListView* fList;
	BButton* fAllow;
	BButton* fDeny;
};

class BlocklistsView : public BGroupView {
public:
	BlocklistsView();
	void Update(const AppState& state);
	void MessageReceived(BMessage* message) override;
	void AttachedToWindow() override;
	void ShowResult(BMessage* message);

private:
	std::string _SelectedId();

	AppState fState;
	BTextControl* fUrl;
	BMenuField* fPresets;
	BColumnListView* fList;
	BStringView* fStatus;
};

class MainWindow : public BWindow {
public:
	MainWindow();

	void MessageReceived(BMessage* message) override;
	bool QuitRequested() override;
	void MenusBeginning() override;

private:
	void _Update();

	AppState fState;
	BCheckBox* fFilter;
	BMenuField* fMode;
	BMenuField* fProfile;
	BStringView* fStatus;
	BTabView* fTabs;
	RulesView* fRules;
	MonitorView* fMonitor;
	BlocklistsView* fBlocklists;
	BMenuItem* fEditItem;
	BMenuItem* fDeleteItem;
	BMenuItem* fToggleItem;
};
