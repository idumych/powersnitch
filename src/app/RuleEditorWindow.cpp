#include "RuleEditorWindow.h"

#include <Alert.h>
#include <Button.h>
#include <Catalog.h>
#include <CheckBox.h>
#include <FilePanel.h>
#include <LayoutBuilder.h>
#include <MenuField.h>
#include <MenuItem.h>
#include <Path.h>
#include <PopUpMenu.h>
#include <RadioButton.h>
#include <StringView.h>
#include <TextControl.h>

#include <ctime>

#include "App.h"

#undef B_TRANSLATION_CONTEXT
#define B_TRANSLATION_CONTEXT "RuleEditor"

using namespace ps;

enum {
	kMsgChoose		= 'choo',
	kMsgRemote		= 'remo',
	kMsgSave		= 'save',
	kMsgCancel		= 'cncl'
};


static BMenuField*
menu_field(const char* label, const std::vector<std::string>& items, int marked,
	uint32 what = 0)
{
	BPopUpMenu* menu = new BPopUpMenu("menu");
	for (size_t i = 0; i < items.size(); i++) {
		BMenuItem* item = new BMenuItem(items[i].c_str(),
			what != 0 ? new BMessage(what) : NULL);
		item->SetMarked((int)i == marked);
		menu->AddItem(item);
	}
	return new BMenuField(label, label, menu);
}


static int
marked_index(BMenuField* field)
{
	return field->Menu()->IndexOf(field->Menu()->FindMarked());
}


RuleEditorWindow::RuleEditorWindow(const Rule& rule, bool isNew)
	:
	BWindow(BRect(0, 0, 100, 100), isNew ? B_TRANSLATE("New rule")
			: B_TRANSLATE("Edit rule"), B_TITLED_WINDOW,
		B_NOT_ZOOMABLE | B_NOT_MINIMIZABLE | B_AUTO_UPDATE_SIZE_LIMITS
			| B_ASYNCHRONOUS_CONTROLS | B_CLOSE_ON_ESCAPE),
	fRule(rule),
	fNew(isNew),
	fPanel(NULL)
{
	const AppState state = app()->State();

	fAllow = new BRadioButton(B_TRANSLATE("Allow"), NULL);
	fDeny = new BRadioButton(B_TRANSLATE("Deny"), NULL);
	(rule.action == RuleAction::Allow ? fAllow : fDeny)->SetValue(B_CONTROL_ON);

	fProcess = new BTextControl(B_TRANSLATE("Program:"), rule.process.c_str(), NULL);
	fProcess->SetToolTip(B_TRANSLATE("The full path of a program, a file name "
		"such as curl, a pattern with * for one folder or file name, or empty "
		"for any program."));
	BButton* choose = new BButton(B_TRANSLATE("Choose…"), new BMessage(kMsgChoose));

	fDirection = menu_field(B_TRANSLATE("Direction:"), {B_TRANSLATE("Outgoing"),
		B_TRANSLATE("Incoming")}, (int)rule.direction);
	// in RemoteKind's order
	fRemote = menu_field(B_TRANSLATE("Remote:"), {B_TRANSLATE("Any server"),
		B_TRANSLATE("Local network"), B_TRANSLATE("Addresses"),
		B_TRANSLATE("Domains"), B_TRANSLATE("Hosts"),
		B_TRANSLATE("The system's DNS servers")}, (int)rule.remote, kMsgRemote);
	std::string targets;
	for (const std::string& t : rule.targets)
		targets += (targets.empty() ? "" : ", ") + t;
	fTargets = new BTextControl("", targets.c_str(), NULL);
	fTargets->SetToolTip(B_TRANSLATE("Separate several entries with commas."));

	fPorts = new BTextControl(B_TRANSLATE("Port:"), rule.ports.c_str(), NULL);
	fPorts->SetToolTip(B_TRANSLATE("Empty means any port. Examples: 443, "
		"80, 443 or 8000-8100."));
	fProtocol = menu_field(B_TRANSLATE("Protocol:"), {B_TRANSLATE("TCP and UDP"),
		"TCP", "UDP"}, (int)rule.protocol);

	std::vector<std::string> lifetimes = {B_TRANSLATE("Forever"),
		B_TRANSLATE("Until restart")};
	int lifetime = rule.lifetime == LifetimeKind::UntilRestart ? 1 : 0;
	// a rule from an alert that ends by itself keeps its end
	if (rule.lifetime == LifetimeKind::Timed || rule.lifetime == LifetimeKind::UntilQuit) {
		lifetimes.push_back(rule.DescribeLifetime());
		lifetime = 2;
	}
	fLifetime = menu_field(B_TRANSLATE("Lifetime:"), lifetimes, lifetime);

	std::vector<std::string> profiles = {B_TRANSLATE("All profiles")};
	int profile = 0;
	for (const std::string& p : state.settings.profiles) {
		profiles.push_back(p);
		if (rule.profile == p)
			profile = (int)profiles.size() - 1;
	}
	fProfile = menu_field(B_TRANSLATE("Profile:"), profiles, profile);

	fHighPriority = new BCheckBox(B_TRANSLATE("High priority (overrides all other rules)"));
	fHighPriority->SetValue(rule.highPriority ? B_CONTROL_ON : B_CONTROL_OFF);
	fNotes = new BTextControl(B_TRANSLATE("Notes:"), rule.notes.c_str(), NULL);

	BButton* cancel = new BButton(B_TRANSLATE("Cancel"), new BMessage(kMsgCancel));
	BButton* save = new BButton(B_TRANSLATE("Save"), new BMessage(kMsgSave));
	save->MakeDefault(true);

	BLayoutBuilder::Group<>(this, B_VERTICAL, B_USE_DEFAULT_SPACING)
		.SetInsets(B_USE_WINDOW_INSETS)
		.AddGrid(B_USE_SMALL_SPACING, B_USE_SMALL_SPACING)
			.Add(new BStringView("action", B_TRANSLATE("Action:")), 0, 0)
			.AddGroup(B_HORIZONTAL, B_USE_DEFAULT_SPACING, 1, 0, 2)
				.Add(fAllow)
				.Add(fDeny)
				.AddGlue()
			.End()
			.AddTextControl(fProcess, 0, 1)
			.Add(choose, 2, 1)
			.AddMenuField(fDirection, 0, 2)
			.AddMenuField(fRemote, 0, 3)
			.Add(fTargets, 1, 4, 2)
			.AddTextControl(fPorts, 0, 5)
			.AddMenuField(fProtocol, 0, 6)
			.AddMenuField(fLifetime, 0, 7)
			.AddMenuField(fProfile, 0, 8)
			.Add(fHighPriority, 1, 9, 2)
			.AddTextControl(fNotes, 0, 10, B_ALIGN_HORIZONTAL_UNSET, 1, 2)
		.End()
		.AddGroup(B_HORIZONTAL)
			.AddGlue()
			.Add(cancel)
			.Add(save)
		.End()
	.End();

	fProcess->TextView()->SetExplicitMinSize(BSize(be_plain_font->StringWidth("m") * 24,
		B_SIZE_UNSET));
	_UpdateTargets();
	BRect frame = app()->Frame("rule editor");
	if (frame.IsValid())
		MoveTo(frame.LeftTop());
	else
		CenterOnScreen();
}


RuleEditorWindow::~RuleEditorWindow()
{
	app()->SetFrame("rule editor", Frame());
	delete fPanel;
}


void
RuleEditorWindow::_UpdateTargets()
{
	const RemoteKind kind = (RemoteKind)marked_index(fRemote);
	const bool needsTargets = kind == RemoteKind::Addresses
		|| kind == RemoteKind::Domains || kind == RemoteKind::Hosts;
	fTargets->SetEnabled(needsTargets);
	fTargets->SetToolTip(kind == RemoteKind::Addresses
		? B_TRANSLATE("Addresses or ranges such as 192.168.1.10, 10.0.0.0/8 or "
			"1.2.3.4-1.2.3.9, separated by commas.")
		: kind == RemoteKind::Domains
			? B_TRANSLATE("Domains such as example.com; they include all their "
				"subdomains. Separate several with commas.")
			: B_TRANSLATE("Host names such as www.example.com, separated by commas."));
}


bool
RuleEditorWindow::_Save()
{
	Rule r = fRule;
	r.action = fAllow->Value() == B_CONTROL_ON ? RuleAction::Allow : RuleAction::Deny;
	r.process = Trim(fProcess->Text());
	r.direction = (Direction)marked_index(fDirection);
	r.remote = (RemoteKind)marked_index(fRemote);
	r.targets.clear();
	if (r.remote == RemoteKind::Addresses || r.remote == RemoteKind::Domains
		|| r.remote == RemoteKind::Hosts) {
		r.targets = Split(fTargets->Text(), ",");
		for (std::string& t : r.targets) {
			if (r.remote != RemoteKind::Addresses)
				t = NormName(t);
		}
	}
	r.ports = Trim(fPorts->Text());
	r.protocol = (Proto)marked_index(fProtocol);
	const int lifetime = marked_index(fLifetime);
	if (lifetime == 0) {
		r.lifetime = LifetimeKind::Forever;
		r.expires.reset();
	} else if (lifetime == 1) {
		r.lifetime = LifetimeKind::UntilRestart;
		r.bootId = app()->State().bootId;
	}
	const int profile = marked_index(fProfile);
	if (profile <= 0)
		r.profile.reset();
	else
		r.profile = fProfile->Menu()->ItemAt(profile)->Label();
	r.highPriority = fHighPriority->Value() == B_CONTROL_ON;
	r.notes = fNotes->Text();

	// check what the user typed, and say what is wrong
	BString problem;
	PortSet ports;
	if (!PortSet::Parse(r.ports, ports))
		problem = B_TRANSLATE("The port isn't valid. Use a number from 0 to "
			"65535, a list such as 80, 443, or a range such as 8000-8100.");
	else if ((r.remote == RemoteKind::Addresses || r.remote == RemoteKind::Domains
			|| r.remote == RemoteKind::Hosts) && r.targets.empty())
		problem = B_TRANSLATE("Enter at least one remote, or choose \"Any server\".");
	else if (r.remote == RemoteKind::Addresses) {
		for (const std::string& t : r.targets) {
			AddressRange range;
			if (!AddressRange::Parse(t, range)) {
				problem = B_TRANSLATE("\"%address%\" isn't an address or a range.");
				problem.ReplaceFirst("%address%", t.c_str());
				break;
			}
		}
	}
	if (!problem.IsEmpty()) {
		BAlert* alert = new BAlert(B_TRANSLATE("Rule"), problem, B_TRANSLATE("OK"),
			NULL, NULL, B_WIDTH_AS_USUAL, B_WARNING_ALERT);
		alert->Go(NULL);
		return false;
	}

	std::vector<Rule> rules = app()->State().rules;
	if (fNew) {
		r.created = (Time)time(NULL);
		rules.push_back(r);
	} else {
		bool replaced = false;
		for (Rule& existing : rules) {
			if (existing.id == r.id) {
				existing = r;
				replaced = true;
			}
		}
		if (!replaced)
			rules.push_back(r);
	}
	if (app()->SetRules(rules) != B_OK) {
		BAlert* alert = new BAlert(B_TRANSLATE("Rule"),
			B_TRANSLATE("The rule couldn't be saved: the PowerSnitch server "
				"doesn't answer."), B_TRANSLATE("OK"), NULL, NULL,
			B_WIDTH_AS_USUAL, B_STOP_ALERT);
		alert->Go(NULL);
		return false;
	}
	return true;
}


void
RuleEditorWindow::MessageReceived(BMessage* message)
{
	switch (message->what) {
		case kMsgRemote:
			_UpdateTargets();
			return;
		case kMsgChoose:
			if (fPanel == NULL) {
				fPanel = new BFilePanel(B_OPEN_PANEL, new BMessenger(this), NULL,
					B_FILE_NODE, false);
				fPanel->Window()->SetTitle(B_TRANSLATE("Choose a program"));
			}
			fPanel->Show();
			return;
		case B_REFS_RECEIVED:
		{
			entry_ref ref;
			if (message->FindRef("refs", &ref) == B_OK) {
				BPath path(&ref);
				fProcess->SetText(path.Path());
			}
			return;
		}
		case kMsgSave:
			if (_Save())
				Quit();
			return;
		case kMsgCancel:
			Quit();
			return;
	}
	BWindow::MessageReceived(message);
}
