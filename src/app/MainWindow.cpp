#include "MainWindow.h"

#include <Alert.h>
#include <Button.h>
#include <Catalog.h>
#include <CheckBox.h>
#include <ColumnListView.h>
#include <ColumnTypes.h>
#include <Entry.h>
#include <File.h>
#include <FilePanel.h>
#include <LayoutBuilder.h>
#include <ListView.h>
#include <MenuBar.h>
#include <MenuField.h>
#include <MenuItem.h>
#include <Path.h>
#include <PopUpMenu.h>
#include <ScrollView.h>
#include <Screen.h>
#include <SeparatorView.h>
#include <StringView.h>
#include <TabView.h>
#include <TextControl.h>
#include <TimeFormat.h>
#include <DateTimeFormat.h>

#include <algorithm>
#include <fstream>
#include <map>
#include <set>
#include <sstream>

#include "App.h"
#include "Cleanup.h"
#include "LsRules.h"
#include "ProgramIcon.h"
#include "Protocol.h"
#include "RuleEditorWindow.h"
#include "Text.h"

#undef B_TRANSLATION_CONTEXT
#define B_TRANSLATION_CONTEXT "MainWindow"

using namespace ps;

enum {
	kMsgFilter			= 'filt',
	kMsgMode			= 'mode',
	kMsgProfile			= 'prof',

	kMsgNewRule			= 'nrul',
	kMsgEditRule		= 'erul',
	kMsgDeleteRule		= 'drul',
	kMsgToggleRule		= 'trul',
	kMsgCleanUp			= 'clup',
	kMsgImport			= 'impo',
	kMsgExport			= 'expo',
	kMsgSearch			= 'srch',
	kMsgRuleSelected	= 'rsel',
	kMsgImportRef		= 'imrf',
	kMsgExportSave		= 'exsv',

	kMsgProgramSelected	= 'psel',
	kMsgRowSelected		= 'wsel',
	kMsgAllowRow		= 'alrw',
	kMsgDenyRow			= 'dnrw',
	kMsgClearHistory	= 'clhi',

	kMsgSubscribe		= 'subs',
	kMsgPreset			= 'pres',
	kMsgUpdateLists		= 'upls',
	kMsgRemoveList		= 'rmls',
	kMsgToggleList		= 'tgls'
};


static BString
local_time(Time t, bool withDate = false)
{
	BString text;
	if (withDate) {
		BDateTimeFormat().Format(text, (time_t)t, B_SHORT_DATE_FORMAT,
			B_SHORT_TIME_FORMAT);
	} else
		BTimeFormat().Format(text, (time_t)t, B_MEDIUM_TIME_FORMAT);
	return text;
}


static void
show_alert(const char* text, alert_type type = B_INFO_ALERT)
{
	BAlert* alert = new BAlert("PowerSnitch", text, B_TRANSLATE("OK"), NULL,
		NULL, B_WIDTH_AS_USUAL, type);
	alert->Go(NULL);
}


// A row that knows what it shows.
class KeyRow : public BRow {
public:
	KeyRow(const std::string& key) : BRow(), fKey(key) {}
	const std::string& Key() const { return fKey; }

private:
	std::string fKey;
};


// "Allowed" in the success colour, "Denied" in the failure colour, like
// SnitchBox's badges.
class StateField : public BStringField {
public:
	StateField(const char* text, int state) : BStringField(text), fState(state) {}
	int State() const { return fState; }	// 1 allowed, 0 denied, else other

private:
	int fState;
};


class StateColumn : public BStringColumn {
public:
	StateColumn(const char* title, float width)
		: BStringColumn(title, width, width / 2, width * 3, B_TRUNCATE_END) {}

	void DrawField(BField* field, BRect rect, BView* parent) override
	{
		const int state = static_cast<StateField*>(field)->State();
		if (state == 1)
			parent->SetHighColor(ui_color(B_SUCCESS_COLOR));
		else if (state == 0)
			parent->SetHighColor(ui_color(B_FAILURE_COLOR));
		BFont font;
		parent->GetFont(&font);
		BFont bold(be_bold_font);
		bold.SetSize(font.Size());
		if (state == 0 || state == 1)
			parent->SetFont(&bold);
		BStringColumn::DrawField(field, rect, parent);
		parent->SetFont(&font);
	}

	bool AcceptsField(const BField* field) const override
	{
		return dynamic_cast<const StateField*>(field) != NULL;
	}
};


static float
em(float n)
{
	return be_plain_font->StringWidth("m") * n;
}


static BColumnListView*
column_list(const char* name)
{
	BColumnListView* list = new BColumnListView(name, B_NAVIGABLE, B_FANCY_BORDER, true);
	list->SetSelectionMode(B_SINGLE_SELECTION_LIST);
	return list;
}


static void
add_string_column(BColumnListView* list, int32 index, const char* title, float width)
{
	list->AddColumn(new BStringColumn(title, em(width), em(width) / 3, em(width) * 4,
		B_TRUNCATE_END), index);
}


static std::string
selected_key(BColumnListView* list)
{
	KeyRow* row = dynamic_cast<KeyRow*>(list->CurrentSelection());
	return row != NULL ? row->Key() : std::string();
}


// a history row's identity, as the server's ConnectionLog keys it: stays the
// same while rows come and go around it
static std::string
record_key(const ConnectionRecord& r)
{
	return r.processPath + "\n" + r.host + "\n" + std::to_string(r.port) + "\n"
		+ std::to_string((int)r.protocol) + std::to_string((int)r.direction);
}


//	#pragma mark - RulesView


enum { kRuleOn, kRuleAction, kRuleProgram, kRuleRule, kRuleLifetime, kRuleProfile };


RulesView::RulesView()
	:
	BGroupView(B_TRANSLATE("Rules"), B_VERTICAL, B_USE_DEFAULT_SPACING),
	fImportPanel(NULL),
	fExportPanel(NULL)
{
	fSearch = new BTextControl(B_TRANSLATE("Search rules:"), "", new BMessage(kMsgSearch));
	fSearch->SetModificationMessage(new BMessage(kMsgSearch));

	fList = column_list("rules");
	fList->AddColumn(new StateColumn(B_TRANSLATE("On"), em(3)), kRuleOn);
	fList->AddColumn(new StateColumn(B_TRANSLATE("Action"), em(6)), kRuleAction);
	add_string_column(fList, kRuleProgram, B_TRANSLATE("Program"), 14);
	add_string_column(fList, kRuleRule, B_TRANSLATE("Rule"), 30);
	add_string_column(fList, kRuleLifetime, B_TRANSLATE("Lifetime"), 9);
	add_string_column(fList, kRuleProfile, B_TRANSLATE("Profile"), 8);
	fList->SetSelectionMessage(new BMessage(kMsgRuleSelected));
	fList->SetInvocationMessage(new BMessage(kMsgEditRule));

	BButton* add = new BButton(B_TRANSLATE("New rule…"), new BMessage(kMsgNewRule));
	fEdit = new BButton(B_TRANSLATE("Edit…"), new BMessage(kMsgEditRule));
	fToggle = new BButton(B_TRANSLATE("Turn off"), new BMessage(kMsgToggleRule));
	fDelete = new BButton(B_TRANSLATE("Delete"), new BMessage(kMsgDeleteRule));
	BButton* cleanUp = new BButton(B_TRANSLATE("Clean up…"), new BMessage(kMsgCleanUp));
	cleanUp->SetToolTip(B_TRANSLATE("Remove duplicate and superfluous rules, and "
		"combine rules of the same kind."));
	BButton* import = new BButton(B_TRANSLATE("Import…"), new BMessage(kMsgImport));
	BButton* exportButton = new BButton(B_TRANSLATE("Export…"), new BMessage(kMsgExport));

	BLayoutBuilder::Group<>(this)
		.SetInsets(B_USE_DEFAULT_SPACING)
		.Add(fSearch)
		.Add(fList)
		.AddGroup(B_HORIZONTAL)
			.Add(add)
			.Add(fEdit)
			.Add(fToggle)
			.Add(fDelete)
			.AddGlue()
			.Add(cleanUp)
			.Add(import)
			.Add(exportButton)
		.End()
	.End();
}


void
RulesView::AttachedToWindow()
{
	BGroupView::AttachedToWindow();
	fSearch->SetTarget(this);
	fList->SetTarget(this);
	for (int32 i = 0; i < CountChildren(); i++) {
		// the button row
		BView* group = ChildAt(i);
		for (int32 j = 0; j < group->CountChildren(); j++) {
			if (BButton* button = dynamic_cast<BButton*>(group->ChildAt(j)))
				button->SetTarget(this);
		}
	}
	_UpdateButtons();
}


void
RulesView::Update(const AppState& state)
{
	fState = state;
	_Fill();
}


void
RulesView::_Fill()
{
	const std::string selected = SelectedId();
	const std::string search = ToLower(fSearch->Text());
	fList->Clear();
	// factory rules first, then by program
	std::vector<const Rule*> rules;
	for (const Rule& r : fState.rules)
		rules.push_back(&r);
	std::stable_sort(rules.begin(), rules.end(), [](const Rule* a, const Rule* b) {
		if (a->factory != b->factory)
			return a->factory;
		return ToLower(a->ProcessName()) < ToLower(b->ProcessName());
	});
	for (const Rule* r : rules) {
		const std::string description = r->Describe();
		if (!search.empty()
			&& ToLower(r->process + " " + r->ProcessName() + " " + description + " "
				+ r->notes).find(search) == std::string::npos)
			continue;
		KeyRow* row = new KeyRow(r->id);
		row->SetField(new StateField(r->enabled ? "✓" : "", r->enabled ? 1 : 2), kRuleOn);
		row->SetField(new StateField(r->action == RuleAction::Allow
			? B_TRANSLATE("Allow") : B_TRANSLATE("Deny"),
			r->action == RuleAction::Allow ? 1 : 0), kRuleAction);
		std::string program = r->ProcessName();
		row->SetField(new BStringField(program.c_str()), kRuleProgram);
		std::string rule = description;
		if (!r->notes.empty())
			rule += " — " + r->notes;
		row->SetField(new BStringField(rule.c_str()), kRuleRule);
		row->SetField(new BStringField(r->DescribeLifetime().c_str()), kRuleLifetime);
		row->SetField(new BStringField(r->profile ? r->profile->c_str()
			: B_TRANSLATE("All")), kRuleProfile);
		fList->AddRow(row);
		if (r->id == selected) {
			fList->AddToSelection(row);
			fList->ScrollTo(row);
		}
	}
	_UpdateButtons();
}


std::string
RulesView::SelectedId()
{
	return selected_key(fList);
}


void
RulesView::_UpdateButtons()
{
	const std::string id = SelectedId();
	const Rule* rule = NULL;
	for (const Rule& r : fState.rules) {
		if (r.id == id)
			rule = &r;
	}
	fEdit->SetEnabled(rule != NULL);
	fToggle->SetEnabled(rule != NULL);
	fToggle->SetLabel(rule != NULL && !rule->enabled ? B_TRANSLATE("Turn on")
		: B_TRANSLATE("Turn off"));
	// factory rules can be turned off, not deleted
	fDelete->SetEnabled(rule != NULL && !rule->factory);
}


void
RulesView::NewRule()
{
	Rule rule;
	(new RuleEditorWindow(rule, true))->Show();
}


void
RulesView::EditSelected()
{
	const std::string id = SelectedId();
	for (const Rule& r : fState.rules) {
		if (r.id == id)
			(new RuleEditorWindow(r, false))->Show();
	}
}


void
RulesView::DeleteSelected()
{
	const std::string id = SelectedId();
	const std::vector<Rule> current = app()->State().rules;
	std::vector<Rule> rules;
	for (const Rule& r : current) {
		if (r.id != id || r.factory)
			rules.push_back(r);
	}
	if (rules.size() != current.size())
		app()->SetRules(rules);
}


void
RulesView::ToggleSelected()
{
	const std::string id = SelectedId();
	std::vector<Rule> rules = app()->State().rules;
	for (Rule& r : rules) {
		if (r.id == id)
			r.enabled = !r.enabled;
	}
	app()->SetRules(rules);
}


void
RulesView::CleanUp()
{
	// programs that are gone (full paths only; patterns and names can't be)
	std::set<std::string> vanished;
	for (const Rule& r : fState.rules) {
		if (!r.process.empty() && r.process[0] == '/'
			&& r.process.find('*') == std::string::npos
			&& !BEntry(r.process.c_str()).Exists())
			vanished.insert(r.process);
	}
	CleanupPlan plan = RuleCleanup::Plan(fState.rules, vanished);
	if (plan.Empty()) {
		show_alert(B_TRANSLATE("The rules are already tidy: nothing to clean up."));
		return;
	}
	const char* rules = B_TRANSLATE("{0, plural, one{# rule} other{# rules}}");
	BString text(B_TRANSLATE("Cleaning up changes no decision. It would turn "
		"%before% into %after%:\n\n"));
	text.ReplaceFirst("%before%", plural(rules, plan.before));
	text.ReplaceFirst("%after%", plural(rules, plan.rules.size()));
	auto line = [&](int count, const char* pattern) {
		if (count > 0)
			text << "• " << plural(pattern, count) << "\n";
	};
	line(plan.generalized, B_TRANSLATE("{0, plural, one{# made to apply to the "
		"next copy or version of its program} other{# made to apply to the next "
		"copy or version of their program}}"));
	line(plan.vanished, B_TRANSLATE("{0, plural, one{# removed: its program is "
		"gone} other{# removed: their program is gone}}"));
	line(plan.redundant, B_TRANSLATE("{0, plural, one{# removed: another rule "
		"already decides the same} other{# removed: other rules already decide "
		"the same}}"));
	if (plan.mergedFrom > 0) {
		BString l(B_TRANSLATE("%from% of the same kind combined into %into%"));
		l.ReplaceFirst("%from%", plural(rules, plan.mergedFrom));
		l.ReplaceFirst("%into%", plural(rules, plan.mergedInto));
		text << "• " << l << "\n";
	}
	BAlert* alert = new BAlert(B_TRANSLATE("Clean up"), text, B_TRANSLATE("Cancel"),
		B_TRANSLATE("Clean up"), NULL, B_WIDTH_AS_USUAL, B_IDEA_ALERT);
	alert->SetShortcut(0, B_ESCAPE);
	// planned again: an alert window may have added a rule meanwhile
	if (alert->Go() == 1)
		app()->SetRules(RuleCleanup::Plan(app()->State().rules, vanished).rules);
}


void
RulesView::Import()
{
	if (fImportPanel == NULL) {
		fImportPanel = new BFilePanel(B_OPEN_PANEL, new BMessenger(this), NULL,
			B_FILE_NODE, false, new BMessage(kMsgImportRef));
		fImportPanel->Window()->SetTitle(B_TRANSLATE("Import rules"));
	}
	fImportPanel->Show();
}


void
RulesView::Export()
{
	if (fExportPanel == NULL) {
		fExportPanel = new BFilePanel(B_SAVE_PANEL, new BMessenger(this), NULL,
			B_FILE_NODE, false, new BMessage(kMsgExportSave));
		fExportPanel->Window()->SetTitle(B_TRANSLATE("Export rules"));
		fExportPanel->SetSaveText("PowerSnitch.lsrules");
	}
	fExportPanel->Show();
}


void
RulesView::MessageReceived(BMessage* message)
{
	switch (message->what) {
		case kMsgSearch:
			_Fill();
			return;
		case kMsgRuleSelected:
			_UpdateButtons();
			return;
		case kMsgNewRule:
			NewRule();
			return;
		case kMsgEditRule:
			EditSelected();
			return;
		case kMsgDeleteRule:
			DeleteSelected();
			return;
		case kMsgToggleRule:
			ToggleSelected();
			return;
		case kMsgCleanUp:
			CleanUp();
			return;
		case kMsgImport:
			Import();
			return;
		case kMsgExport:
			Export();
			return;
		case kMsgImportRef:
		{
			entry_ref ref;
			if (message->FindRef("refs", &ref) != B_OK)
				return;
			BPath path(&ref);
			std::ifstream in(path.Path(), std::ios::binary);
			std::stringstream text;
			text << in.rdbuf();
			int32 rules = 0, denied = 0;
			if (app()->Link().Import(text.str(), &rules, &denied) != B_OK) {
				show_alert(B_TRANSLATE("The file couldn't be read as rules or as a "
					"blocklist. PowerSnitch reads .lsrules files, hosts files and "
					"lists with one domain per line."), B_WARNING_ALERT);
				return;
			}
			BString text2(B_TRANSLATE("Imported %rules% and %denied%."));
			text2.ReplaceFirst("%rules%", plural(B_TRANSLATE(
				"{0, plural, one{# rule} other{# rules}}"), rules));
			text2.ReplaceFirst("%denied%", plural(B_TRANSLATE(
				"{0, plural, one{# denied domain} other{# denied domains}}"), denied));
			show_alert(text2);
			return;
		}
		case kMsgExportSave:
		{
			entry_ref directory;
			const char* name;
			if (message->FindRef("directory", &directory) != B_OK
				|| message->FindString("name", &name) != B_OK)
				return;
			BPath path(&directory);
			path.Append(name);
			std::string content;
			if (app()->Link().Export(content) != B_OK)
				return;
			BFile file(path.Path(), B_WRITE_ONLY | B_CREATE_FILE | B_ERASE_FILE);
			if (file.InitCheck() != B_OK
				|| file.Write(content.data(), content.size()) != (ssize_t)content.size())
				show_alert(B_TRANSLATE("The rules couldn't be saved there."), B_STOP_ALERT);
			return;
		}
	}
	BGroupView::MessageReceived(message);
}


//	#pragma mark - MonitorView


enum { kConnState, kConnProgram, kConnRemote, kConnPort, kConnDirection,
	kConnCount, kConnLast };


// A program in the Network Monitor's list: icon, name, a line of numbers.
class ProgramItem : public BListItem {
public:
	ProgramItem(const std::string& path, const std::string& name,
			const std::string& detail, bool attention)
		:
		fPath(path), fName(name), fDetail(detail), fAttention(attention),
		fIcon(program_icon(path, roundf(32 * be_plain_font->Size() / 12)))
	{
	}

	~ProgramItem() { delete fIcon; }

	const std::string& Path() const { return fPath; }

	void Update(BView* owner, const BFont* font) override
	{
		BListItem::Update(owner, font);
		font_height height;
		font->GetHeight(&height);
		const float lines = 2 * ceilf(height.ascent + height.descent + height.leading);
		SetHeight(std::max(lines, fIcon != NULL ? fIcon->Bounds().Height() + 1 : 0) + 8);
	}

	void DrawItem(BView* owner, BRect frame, bool /*complete*/) override
	{
		const bool selected = IsSelected();
		owner->SetLowColor(ui_color(selected ? B_LIST_SELECTED_BACKGROUND_COLOR
			: B_LIST_BACKGROUND_COLOR));
		owner->FillRect(frame, B_SOLID_LOW);
		float x = frame.left + 4;
		if (fIcon != NULL) {
			owner->SetDrawingMode(B_OP_ALPHA);
			owner->DrawBitmap(fIcon, BPoint(x, frame.top
				+ (frame.Height() - fIcon->Bounds().Height()) / 2));
			owner->SetDrawingMode(B_OP_COPY);
			x += fIcon->Bounds().Width() + 8;
		}
		font_height height;
		owner->GetFontHeight(&height);
		const float line = ceilf(height.ascent + height.descent + height.leading);
		const rgb_color text = ui_color(selected ? B_LIST_SELECTED_ITEM_TEXT_COLOR
			: B_LIST_ITEM_TEXT_COLOR);
		owner->SetHighColor(text);
		BFont font;
		owner->GetFont(&font);
		BFont bold(be_bold_font);
		bold.SetSize(font.Size());
		owner->SetFont(&bold);
		BString name(fName.c_str());
		owner->TruncateString(&name, B_TRUNCATE_END, frame.right - x - 4);
		const float top = frame.top + (frame.Height() - 2 * line) / 2 + height.ascent;
		owner->DrawString(name, BPoint(x, top));
		if (fAttention) {
			owner->SetHighColor(ui_color(B_FAILURE_COLOR));
			owner->DrawString(" ●");
			owner->SetHighColor(text);
		}
		owner->SetFont(&font);
		owner->SetHighColor(tint_color(text, selected ? B_LIGHTEN_1_TINT : B_LIGHTEN_2_TINT));
		BString detail(fDetail.c_str());
		owner->TruncateString(&detail, B_TRUNCATE_END, frame.right - x - 4);
		owner->DrawString(detail, BPoint(x, top + line));
	}

private:
	std::string fPath;
	std::string fName;
	std::string fDetail;
	bool fAttention;
	BBitmap* fIcon;
};


MonitorView::MonitorView()
	:
	BGroupView(B_TRANSLATE("Network monitor"), B_VERTICAL, B_USE_DEFAULT_SPACING)
{
	fPrograms = new BListView("programs");
	fPrograms->SetSelectionMessage(new BMessage(kMsgProgramSelected));
	BScrollView* programsScroll = new BScrollView("programs scroll", fPrograms, 0,
		false, true, B_FANCY_BORDER);
	programsScroll->SetExplicitPreferredSize(BSize(em(24), B_SIZE_UNSET));
	programsScroll->SetExplicitMaxSize(BSize(em(32), B_SIZE_UNLIMITED));

	fList = column_list("connections");
	fList->AddColumn(new StateColumn(B_TRANSLATE("State"), em(7)), kConnState);
	add_string_column(fList, kConnProgram, B_TRANSLATE("Program"), 11);
	add_string_column(fList, kConnRemote, B_TRANSLATE("Remote"), 16);
	add_string_column(fList, kConnPort, B_TRANSLATE("Port"), 6);
	add_string_column(fList, kConnDirection, B_TRANSLATE("Direction"), 7);
	fList->AddColumn(new BIntegerColumn(B_TRANSLATE("Count"), em(5), em(3), em(10),
		B_ALIGN_RIGHT), kConnCount);
	// wide enough for date and time: narrower, BDateColumn drops the time
	fList->AddColumn(new BDateColumn(B_TRANSLATE("Last"), em(13), em(3), em(20)),
		kConnLast);
	fList->SetSortColumn(fList->ColumnAt(kConnLast), false, false);
	fList->SetSelectionMessage(new BMessage(kMsgRowSelected));

	BStringView* info = new BStringView("info", B_TRANSLATE("Connections since the "
		"PowerSnitch server started."));
	info->SetHighUIColor(B_PANEL_TEXT_COLOR, B_DARKEN_1_TINT);
	fAllow = new BButton(B_TRANSLATE("Allow…"), new BMessage(kMsgAllowRow));
	fAllow->SetToolTip(B_TRANSLATE("Create a rule that allows the selected connection."));
	fDeny = new BButton(B_TRANSLATE("Deny…"), new BMessage(kMsgDenyRow));
	fDeny->SetToolTip(B_TRANSLATE("Create a rule that denies the selected connection."));
	BButton* clear = new BButton(B_TRANSLATE("Clear history"),
		new BMessage(kMsgClearHistory));

	BLayoutBuilder::Group<>(this)
		.SetInsets(B_USE_DEFAULT_SPACING)
		.AddSplit(B_HORIZONTAL, B_USE_SMALL_SPACING, 1.0f)
			.Add(programsScroll, 0.3f)
			.Add(fList, 0.7f)
		.End()
		.AddGroup(B_HORIZONTAL)
			.Add(info)
			.AddGlue()
			.Add(fAllow)
			.Add(fDeny)
			.Add(clear)
		.End()
	.End();
}


void
MonitorView::AttachedToWindow()
{
	BGroupView::AttachedToWindow();
	fPrograms->SetTarget(this);
	fList->SetTarget(this);
	fAllow->SetTarget(this);
	fDeny->SetTarget(this);
	BView* group = fAllow->Parent();
	for (int32 i = 0; i < group->CountChildren(); i++) {
		if (BButton* button = dynamic_cast<BButton*>(group->ChildAt(i)))
			button->SetTarget(this);
	}
	fAllow->SetEnabled(false);
	fDeny->SetEnabled(false);
	UpdateHistory();
}


void
MonitorView::Update(const AppState& /*state*/)
{
	// the whole history is big: only for a visible Monitor tab
	if (Window() != NULL && !IsHidden())
		UpdateHistory();
}


void
MonitorView::Show()
{
	// the tab was selected
	BGroupView::Show();
	UpdateHistory();
}


void
MonitorView::UpdateHistory()
{
	std::vector<ConnectionRecord> history;
	if (!app()->Link().FetchHistory(history))
		return;
	fHistory = history;
	_FillPrograms();
	_FillConnections();
}


void
MonitorView::_FillPrograms()
{
	struct Summary {
		int remotes = 0;
		Time last = 0;
		bool denied = false;
	};
	std::map<std::string, Summary> programs;
	std::set<std::string> remotes;
	bool anyDenied = false;
	for (const ConnectionRecord& r : fHistory) {
		Summary& s = programs[r.processPath];
		s.remotes++;
		s.last = std::max(s.last, r.lastSeen);
		s.denied |= r.allowed == false || r.pending;
		anyDenied |= s.denied;
		remotes.insert(r.host);
	}
	// keep the selection over a refresh
	const int32 scroll = fPrograms->IndexOf(BPoint(0, fPrograms->Bounds().top));
	while (BListItem* item = fPrograms->RemoveItem((int32)0))
		delete item;
	const char* remoteCount = B_TRANSLATE("{0, plural, one{# remote} other{# remotes}}");
	BString all(B_TRANSLATE("%programs% · %remotes%"));
	all.ReplaceFirst("%programs%", plural(B_TRANSLATE(
		"{0, plural, one{# program} other{# programs}}"), programs.size()));
	all.ReplaceFirst("%remotes%", plural(remoteCount, remotes.size()));
	fPrograms->AddItem(new ProgramItem("", B_TRANSLATE("All programs"),
		all.String(), anyDenied));
	std::vector<std::pair<std::string, Summary>> sorted(programs.begin(), programs.end());
	std::sort(sorted.begin(), sorted.end(), [](const auto& a, const auto& b) {
		return ToLower(NameOf(a.first)) < ToLower(NameOf(b.first));
	});
	int32 selection = 0;
	for (const auto& p : sorted) {
		BString detail(B_TRANSLATE("%remotes% · last %time%"));
		detail.ReplaceFirst("%remotes%", plural(remoteCount, p.second.remotes));
		detail.ReplaceFirst("%time%", local_time(p.second.last).String());
		const std::string name = p.first.empty() ? std::string(B_TRANSLATE("Unknown program"))
			: NameOf(p.first);
		fPrograms->AddItem(new ProgramItem(p.first, name, detail.String(), p.second.denied));
		if (p.first == fProgram && !fProgram.empty())
			selection = fPrograms->CountItems() - 1;
	}
	fPrograms->SetSelectionMessage(NULL);
	fPrograms->Select(selection);
	fPrograms->SetSelectionMessage(new BMessage(kMsgProgramSelected));
	if (scroll > 0)
		fPrograms->ScrollToSelection();
}


void
MonitorView::_FillConnections()
{
	const std::string selected = selected_key(fList);
	fList->Clear();
	for (const ConnectionRecord& r : fHistory) {
		if (!fProgram.empty() && r.processPath != fProgram)
			continue;
		KeyRow* row = new KeyRow(record_key(r));
		const int state = r.pending ? 2 : !r.allowed ? 3 : *r.allowed ? 1 : 0;
		const char* label = r.pending ? B_TRANSLATE("Asking")
			: !r.allowed ? B_TRANSLATE("No rule")
			: *r.allowed ? B_TRANSLATE("Allowed") : B_TRANSLATE("Denied");
		row->SetField(new StateField(label, state), kConnState);
		row->SetField(new BStringField(r.connection.ProcessName().c_str()), kConnProgram);
		row->SetField(new BStringField(r.host.c_str()), kConnRemote);
		std::string port = std::to_string(r.port) + (r.protocol == Proto::Tcp ? " TCP" : " UDP");
		row->SetField(new BStringField(port.c_str()), kConnPort);
		row->SetField(new BStringField(r.direction == Direction::Outgoing
			? B_TRANSLATE("→ outgoing") : B_TRANSLATE("← incoming")), kConnDirection);
		row->SetField(new BIntegerField(r.count), kConnCount);
		time_t lastSeen = (time_t)r.lastSeen;
		row->SetField(new BDateField(&lastSeen), kConnLast);
		fList->AddRow(row);
		if (row->Key() == selected)
			fList->AddToSelection(row);
	}
	fAllow->SetEnabled(fList->CurrentSelection() != NULL);
	fDeny->SetEnabled(fList->CurrentSelection() != NULL);
}


void
MonitorView::_CreateRule(bool allow)
{
	const std::string key = selected_key(fList);
	auto found = std::find_if(fHistory.begin(), fHistory.end(),
		[&](const ConnectionRecord& r) { return record_key(r) == key; });
	if (key.empty() || found == fHistory.end())
		return;
	const ConnectionRecord& r = *found;
	Rule rule;
	rule.action = allow ? RuleAction::Allow : RuleAction::Deny;
	rule.process = AlertRules::ProcessPattern(r.processPath);
	rule.direction = r.direction;
	if (!r.connection.hostnames.empty()) {
		rule.remote = RemoteKind::Hosts;
		rule.targets = {ToLower(r.connection.hostnames[0])};
	} else {
		rule.remote = RemoteKind::Addresses;
		rule.targets = {r.remote.ToString()};
	}
	(new RuleEditorWindow(rule, true))->Show();
}


void
MonitorView::MessageReceived(BMessage* message)
{
	switch (message->what) {
		case kMsgProgramSelected:
		{
			ProgramItem* item = dynamic_cast<ProgramItem*>(
				fPrograms->ItemAt(fPrograms->CurrentSelection()));
			fProgram = item != NULL ? item->Path() : "";
			_FillConnections();
			return;
		}
		case kMsgRowSelected:
			fAllow->SetEnabled(fList->CurrentSelection() != NULL);
			fDeny->SetEnabled(fList->CurrentSelection() != NULL);
			return;
		case kMsgAllowRow:
			_CreateRule(true);
			return;
		case kMsgDenyRow:
			_CreateRule(false);
			return;
		case kMsgClearHistory:
			app()->Link().ClearHistory();
			UpdateHistory();
			return;
	}
	BGroupView::MessageReceived(message);
}


//	#pragma mark - BlocklistsView


enum { kListOn, kListName, kListEntries, kListUpdated, kListAddress };


BlocklistsView::BlocklistsView()
	:
	BGroupView(B_TRANSLATE("Blocklists"), B_VERTICAL, B_USE_DEFAULT_SPACING)
{
	fUrl = new BTextControl(B_TRANSLATE("Address:"), "", new BMessage(kMsgSubscribe));
	fUrl->SetToolTip(B_TRANSLATE("The address of a list (.lsrules, hosts file or "
		"one domain per line), or pick a suggestion."));
	BPopUpMenu* presets = new BPopUpMenu(B_TRANSLATE("Suggestions"), true, false);
	for (const LsRules::Preset& p : LsRules::kPresets) {
		BMessage* message = new BMessage(kMsgPreset);
		message->AddString("url", p.url);
		message->AddString("name", p.name);
		presets->AddItem(new BMenuItem(p.name, message));
	}
	fPresets = new BMenuField("presets", NULL, presets);
	BButton* subscribe = new BButton(B_TRANSLATE("Subscribe"), new BMessage(kMsgSubscribe));

	fList = column_list("blocklists");
	fList->AddColumn(new StateColumn(B_TRANSLATE("On"), em(3)), kListOn);
	add_string_column(fList, kListName, B_TRANSLATE("Name"), 18);
	fList->AddColumn(new BIntegerColumn(B_TRANSLATE("Entries"), em(6), em(4), em(10),
		B_ALIGN_RIGHT), kListEntries);
	add_string_column(fList, kListUpdated, B_TRANSLATE("Updated"), 11);
	add_string_column(fList, kListAddress, B_TRANSLATE("Address"), 26);
	fList->SetInvocationMessage(new BMessage(kMsgToggleList));

	BStringView* info = new BStringView("info", B_TRANSLATE("A blocklist denies all "
		"programs' connections to the listed domains and their subdomains. Your "
		"own allow rules for a host or domain take precedence."));
	info->SetHighUIColor(B_PANEL_TEXT_COLOR, B_DARKEN_1_TINT);
	info->SetExplicitMinSize(BSize(em(10), B_SIZE_UNSET));
	info->SetTruncation(B_TRUNCATE_END);
	info->SetToolTip(info->Text());
	fStatus = new BStringView("status", "");

	BLayoutBuilder::Group<>(this)
		.SetInsets(B_USE_DEFAULT_SPACING)
		.AddGroup(B_HORIZONTAL)
			.Add(fUrl, 1.0f)
			.Add(fPresets, 0.0f)
			.Add(subscribe)
		.End()
		.Add(fList)
		.Add(info)
		.AddGroup(B_HORIZONTAL)
			.Add(fStatus)
			.AddGlue()
			.Add(new BButton(B_TRANSLATE("Turn on/off"), new BMessage(kMsgToggleList)))
			.Add(new BButton(B_TRANSLATE("Update now"), new BMessage(kMsgUpdateLists)))
			.Add(new BButton(B_TRANSLATE("Remove"), new BMessage(kMsgRemoveList)))
		.End()
	.End();
}


void
BlocklistsView::AttachedToWindow()
{
	BGroupView::AttachedToWindow();
	fUrl->SetTarget(this);
	fPresets->Menu()->SetTargetForItems(this);
	fList->SetTarget(this);
	for (int32 i = 0; i < CountChildren(); i++) {
		BView* group = ChildAt(i);
		for (int32 j = 0; j < group->CountChildren(); j++) {
			if (BButton* button = dynamic_cast<BButton*>(group->ChildAt(j)))
				button->SetTarget(this);
		}
	}
}


void
BlocklistsView::Update(const AppState& state)
{
	fState = state;
	const std::string selected = _SelectedId();
	fList->Clear();
	for (const Blocklist& b : state.blocklists) {
		KeyRow* row = new KeyRow(b.id);
		row->SetField(new StateField(b.enabled ? "✓" : "", b.enabled ? 1 : 2), kListOn);
		row->SetField(new BStringField(b.name.empty() ? b.url.c_str() : b.name.c_str()),
			kListName);
		row->SetField(new BIntegerField(b.count), kListEntries);
		row->SetField(new BStringField(b.updated ? local_time(*b.updated, true).String()
			: B_TRANSLATE("not yet")), kListUpdated);
		row->SetField(new BStringField(b.url.empty() ? B_TRANSLATE("(imported)")
			: b.url.c_str()), kListAddress);
		fList->AddRow(row);
		if (b.id == selected)
			fList->AddToSelection(row);
	}
}


std::string
BlocklistsView::_SelectedId()
{
	return selected_key(fList);
}


void
BlocklistsView::ShowResult(BMessage* message)
{
	const char* id = message->GetString("id", "");
	const char* error = message->GetString("error", NULL);
	std::string name = id;
	for (const Blocklist& b : fState.blocklists) {
		if (b.id == id)
			name = b.name.empty() ? b.url : b.name;
	}
	BString text(error != NULL ? B_TRANSLATE("%list%: %error%")
		: B_TRANSLATE("%list% is up to date."));
	text.ReplaceFirst("%list%", name.c_str());
	if (error != NULL)
		text.ReplaceFirst("%error%", error);
	fStatus->SetText(text);
}


void
BlocklistsView::MessageReceived(BMessage* message)
{
	switch (message->what) {
		case kMsgPreset:
			fUrl->SetText(message->GetString("url", ""));
			return;
		case kMsgSubscribe:
		{
			std::string url = Trim(fUrl->Text());
			if (url.empty())
				return;
			if (url.compare(0, 8, "https://") != 0 && url.compare(0, 7, "http://") != 0) {
				show_alert(B_TRANSLATE("That isn't a web address. It should start "
					"with https://."), B_WARNING_ALERT);
				return;
			}
			std::string name;
			for (const LsRules::Preset& p : LsRules::kPresets) {
				if (url == p.url)
					name = p.name;
			}
			if (app()->Link().AddBlocklist(url, name) == B_OK) {
				fUrl->SetText("");
				fStatus->SetText(B_TRANSLATE("Downloading the list…"));
			}
			return;
		}
		case kMsgUpdateLists:
			if (app()->Link().UpdateBlocklists() == B_OK)
				fStatus->SetText(B_TRANSLATE("Downloading the lists…"));
			return;
		case kMsgRemoveList:
		{
			const std::string id = _SelectedId();
			if (!id.empty())
				app()->Link().RemoveBlocklist(id);
			return;
		}
		case kMsgToggleList:
		{
			const std::string id = _SelectedId();
			for (const Blocklist& b : fState.blocklists) {
				if (b.id == id)
					app()->Link().EnableBlocklist(id, !b.enabled);
			}
			return;
		}
	}
	BGroupView::MessageReceived(message);
}


//	#pragma mark - MainWindow


MainWindow::MainWindow()
	:
	BWindow(BRect(0, 0, 900, 560), "PowerSnitch", B_TITLED_WINDOW,
		B_AUTO_UPDATE_SIZE_LIMITS | B_ASYNCHRONOUS_CONTROLS)
{
	BMenuBar* menuBar = new BMenuBar("menu");
	BMenu* appMenu = new BMenu("PowerSnitch");
	appMenu->AddItem(new BMenuItem(B_TRANSLATE("About PowerSnitch…"),
		new BMessage(B_ABOUT_REQUESTED)));
	appMenu->AddItem(new BMenuItem(B_TRANSLATE("Settings…"),
		new BMessage(kMsgShowSettings), ','));
	appMenu->AddSeparatorItem();
	appMenu->AddItem(new BMenuItem(B_TRANSLATE("Quit"),
		new BMessage(B_QUIT_REQUESTED), 'Q'));
	appMenu->SetTargetForItems(be_app);
	menuBar->AddItem(appMenu);

	BMenu* rulesMenu = new BMenu(B_TRANSLATE("Rules"));
	rulesMenu->AddItem(new BMenuItem(B_TRANSLATE("New rule…"), new BMessage(kMsgNewRule), 'N'));
	rulesMenu->AddItem(fEditItem = new BMenuItem(B_TRANSLATE("Edit rule…"),
		new BMessage(kMsgEditRule), 'E'));
	rulesMenu->AddItem(fToggleItem = new BMenuItem(B_TRANSLATE("Rule turned on"),
		new BMessage(kMsgToggleRule)));
	rulesMenu->AddItem(fDeleteItem = new BMenuItem(B_TRANSLATE("Delete rule"),
		new BMessage(kMsgDeleteRule)));
	rulesMenu->AddSeparatorItem();
	rulesMenu->AddItem(new BMenuItem(B_TRANSLATE("Clean up…"), new BMessage(kMsgCleanUp)));
	rulesMenu->AddSeparatorItem();
	rulesMenu->AddItem(new BMenuItem(B_TRANSLATE("Import…"), new BMessage(kMsgImport)));
	rulesMenu->AddItem(new BMenuItem(B_TRANSLATE("Export…"), new BMessage(kMsgExport)));
	menuBar->AddItem(rulesMenu);

	fFilter = new BCheckBox(B_TRANSLATE("Network filter"), new BMessage(kMsgFilter));
	BPopUpMenu* modes = new BPopUpMenu("mode");
	for (const char* label : {B_TRANSLATE("Alert mode – ask"),
			B_TRANSLATE("Silent mode – allow all"), B_TRANSLATE("Silent mode – deny all")})
		modes->AddItem(new BMenuItem(label, new BMessage(kMsgMode)));
	fMode = new BMenuField("mode", B_TRANSLATE("Mode:"), modes);
	fProfile = new BMenuField("profile", B_TRANSLATE("Profile:"), new BPopUpMenu("profile"));
	fStatus = new BStringView("status", "");
	BFont bold(be_bold_font);
	fStatus->SetFont(&bold);

	fTabs = new BTabView("tabs", B_WIDTH_FROM_LABEL);
	fTabs->SetBorder(B_NO_BORDER);
	fRules = new RulesView();
	fMonitor = new MonitorView();
	fBlocklists = new BlocklistsView();
	fTabs->AddTab(fRules);
	fTabs->AddTab(fMonitor);
	fTabs->AddTab(fBlocklists);

	BLayoutBuilder::Group<>(this, B_VERTICAL, 0)
		.Add(menuBar)
		.AddGroup(B_HORIZONTAL, B_USE_DEFAULT_SPACING)
			.SetInsets(B_USE_WINDOW_INSETS, B_USE_SMALL_INSETS, B_USE_WINDOW_INSETS,
				B_USE_SMALL_INSETS)
			.Add(fFilter)
			.Add(fMode)
			.Add(fProfile)
			.AddGlue()
			.Add(fStatus)
		.End()
		.Add(new BSeparatorView(B_HORIZONTAL))
		.Add(fTabs)
	.End();

	SetSizeLimits(em(60), B_SIZE_UNLIMITED, em(30), B_SIZE_UNLIMITED);
	BRect frame = app()->Frame("main");
	if (frame.IsValid()) {
		MoveTo(frame.LeftTop());
		ResizeTo(frame.Width(), frame.Height());
	} else {
		// SnitchBox's size, scaled with the font, but never past the screen
		BRect screen = BScreen(this).Frame();
		ResizeTo(std::min(em(105), screen.Width() - 40),
			std::min(em(52), screen.Height() - 60));
		CenterOnScreen();
	}
}


bool
MainWindow::QuitRequested()
{
	app()->SetFrame("main", Frame());
	// the server keeps filtering; it starts the app again for an alert
	be_app->PostMessage(B_QUIT_REQUESTED);
	return true;
}


void
MainWindow::MenusBeginning()
{
	const std::string id = fRules->SelectedId();
	const Rule* rule = NULL;
	for (const Rule& r : fState.rules) {
		if (r.id == id)
			rule = &r;
	}
	fEditItem->SetEnabled(rule != NULL);
	fToggleItem->SetEnabled(rule != NULL);
	fToggleItem->SetMarked(rule != NULL && rule->enabled);
	fDeleteItem->SetEnabled(rule != NULL && !rule->factory);
	BWindow::MenusBeginning();
}


void
MainWindow::_Update()
{
	fState = app()->State();
	const Settings& s = fState.settings;
	fFilter->SetValue(s.filterEnabled ? B_CONTROL_ON : B_CONTROL_OFF);
	BMenuItem* mode = fMode->Menu()->ItemAt((int32)s.mode);
	if (mode != NULL)
		mode->SetMarked(true);

	BMenu* profiles = fProfile->Menu();
	while (BMenuItem* item = profiles->RemoveItem((int32)0))
		delete item;
	BMenuItem* none = new BMenuItem(B_TRANSLATE("No profile"), new BMessage(kMsgProfile));
	profiles->AddItem(none);
	none->SetMarked(!s.activeProfile);
	for (const std::string& p : s.profiles) {
		BMessage* message = new BMessage(kMsgProfile);
		message->AddString("profile", p.c_str());
		BMenuItem* item = new BMenuItem(p.c_str(), message);
		item->SetMarked(s.activeProfile == p);
		profiles->AddItem(item);
	}
	profiles->SetTargetForItems(this);
	fProfile->SetEnabled(!s.profiles.empty());

	// a green "active", like SnitchBox's badge; red when nothing is filtered
	if (fState.filter == -1) {
		fStatus->SetText(B_TRANSLATE("Server not running"));
		fStatus->SetHighUIColor(B_FAILURE_COLOR);
	} else if (fState.filter == PS_FILTER_UNAVAILABLE) {
		fStatus->SetText(B_TRANSLATE("No connection filter in this system"));
		fStatus->SetHighUIColor(B_FAILURE_COLOR);
	} else if (fState.filter == PS_FILTER_TAKEN) {
		fStatus->SetText(B_TRANSLATE("Another firewall holds the filter"));
		fStatus->SetHighUIColor(B_FAILURE_COLOR);
	} else if (!s.filterEnabled) {
		fStatus->SetText(B_TRANSLATE("Filter off"));
		fStatus->SetHighUIColor(B_FAILURE_COLOR);
	} else {
		fStatus->SetText(B_TRANSLATE("Filter active"));
		fStatus->SetHighUIColor(B_SUCCESS_COLOR);
	}

	fRules->Update(fState);
	fBlocklists->Update(fState);
	fMonitor->Update(fState);
}


void
MainWindow::MessageReceived(BMessage* message)
{
	switch (message->what) {
		case kMsgStateChanged:
			_Update();
			return;
		case kMsgHistoryChanged:
			if (fTabs->Selection() == 1)
				fMonitor->UpdateHistory();
			return;
		case kMsgBlocklistResult:
			fBlocklists->ShowResult(message);
			return;
		case B_ABOUT_REQUESTED:
		case kMsgShowSettings:
			be_app->PostMessage(message);
			return;

		case kMsgFilter:
		{
			const bool on = fFilter->Value() == B_CONTROL_ON;
			if (!on) {
				BAlert* alert = new BAlert(B_TRANSLATE("Network filter"),
					B_TRANSLATE("Without the network filter, every program can "
						"connect anywhere. Turn it off?"),
					B_TRANSLATE("Keep it on"), B_TRANSLATE("Turn off"), NULL,
					B_WIDTH_AS_USUAL, B_WARNING_ALERT);
				alert->SetShortcut(0, B_ESCAPE);
				if (alert->Go() != 1) {
					fFilter->SetValue(B_CONTROL_ON);
					return;
				}
			}
			Settings s = app()->State().settings;
			s.filterEnabled = on;
			app()->SetSettings(s);
			return;
		}
		case kMsgMode:
		{
			Settings s = app()->State().settings;
			s.mode = (OperationMode)fMode->Menu()->IndexOf(fMode->Menu()->FindMarked());
			app()->SetSettings(s);
			return;
		}
		case kMsgProfile:
		{
			const char* name;
			std::optional<std::string> profile;
			if (message->FindString("profile", &name) == B_OK)
				profile = name;
			app()->Link().ChooseProfile(profile);
			return;
		}

		case kMsgNewRule:
		case kMsgEditRule:
		case kMsgDeleteRule:
		case kMsgToggleRule:
		case kMsgCleanUp:
		case kMsgImport:
		case kMsgExport:
			fTabs->Select(0);
			PostMessage(message, fRules);
			return;
	}
	BWindow::MessageReceived(message);
}
