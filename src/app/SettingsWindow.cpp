#include "SettingsWindow.h"

#include <Alert.h>
#include <Box.h>
#include <Button.h>
#include <Catalog.h>
#include <CheckBox.h>
#include <GroupLayout.h>
#include <LayoutBuilder.h>
#include <ListView.h>
#include <MenuField.h>
#include <MenuItem.h>
#include <PopUpMenu.h>
#include <ScrollView.h>
#include <StringView.h>
#include <TextControl.h>

#include <algorithm>
#include <set>

#include "App.h"
#include "Profiles.h"
#include "Text.h"

#undef B_TRANSLATION_CONTEXT
#define B_TRANSLATION_CONTEXT "SettingsWindow"

using namespace ps;

enum {
	kMsgIncoming		= 'inco',
	kMsgAutoUpdate		= 'auup',
	kMsgAddProfile		= 'adpr',
	kMsgProfileNamed	= 'prnm',
	kMsgDeleteProfile	= 'dlpr',
	kMsgBinding			= 'bind',	// "network", "choice" int32, "profile"
	kMsgOtherNetworks	= 'othn',	// "choice" int32, "profile"
	kMsgFactoryRules	= 'fact'
};

// choices in a network's menu
enum { kLikeOthers, kNoProfile, kProfile, kNoSwitch };


// Asks for a new profile's name.
class NameWindow : public BWindow {
public:
	NameWindow(BWindow* target)
		:
		BWindow(BRect(0, 0, 100, 100), B_TRANSLATE("Add profile"),
			B_MODAL_WINDOW_LOOK, B_MODAL_SUBSET_WINDOW_FEEL,
			B_NOT_RESIZABLE | B_NOT_ZOOMABLE | B_AUTO_UPDATE_SIZE_LIMITS
				| B_CLOSE_ON_ESCAPE),
		fTarget(target)
	{
		AddToSubset(target);
		fName = new BTextControl(B_TRANSLATE("Name:"), "", NULL);
		BButton* cancel = new BButton(B_TRANSLATE("Cancel"), new BMessage(B_QUIT_REQUESTED));
		BButton* add = new BButton(B_TRANSLATE("Add profile"), new BMessage('ok  '));
		add->MakeDefault(true);
		BLayoutBuilder::Group<>(this, B_VERTICAL)
			.SetInsets(B_USE_WINDOW_INSETS)
			.Add(fName)
			.AddGroup(B_HORIZONTAL)
				.AddGlue()
				.Add(cancel)
				.Add(add)
			.End()
		.End();
		fName->SetExplicitMinSize(BSize(be_plain_font->StringWidth("m") * 20, B_SIZE_UNSET));
		fName->MakeFocus(true);
		CenterIn(target->Frame());
	}

	void MessageReceived(BMessage* message) override
	{
		if (message->what == 'ok  ') {
			std::string name = Trim(fName->Text());
			if (!name.empty()) {
				BMessage named(kMsgProfileNamed);
				named.AddString("name", name.c_str());
				BMessenger(fTarget).SendMessage(&named);
			}
			Quit();
			return;
		}
		BWindow::MessageReceived(message);
	}

private:
	BWindow* fTarget;
	BTextControl* fName;
};


static BTextView*
note(const char* text)
{
	BTextView* view = new BTextView("note");
	view->SetText(text);
	view->MakeEditable(false);
	view->MakeSelectable(false);
	view->SetWordWrap(true);
	view->SetViewUIColor(B_PANEL_BACKGROUND_COLOR);
	view->SetLowUIColor(B_PANEL_BACKGROUND_COLOR);
	rgb_color color = tint_color(ui_color(B_PANEL_TEXT_COLOR), B_DARKEN_1_TINT);
	view->SetFontAndColor(be_plain_font, B_FONT_ALL, &color);
	view->SetInsets(0, 0, 0, 0);
	view->SetExplicitMinSize(BSize(be_plain_font->StringWidth("m") * 30, B_SIZE_UNSET));
	return view;
}


static BBox*
box(const char* label)
{
	BBox* b = new BBox(label);
	b->SetLabel(label);
	return b;
}


SettingsWindow::SettingsWindow()
	:
	BWindow(BRect(0, 0, 100, 100), B_TRANSLATE("PowerSnitch settings"),
		B_TITLED_WINDOW, B_NOT_ZOOMABLE | B_AUTO_UPDATE_SIZE_LIMITS
			| B_ASYNCHRONOUS_CONTROLS | B_CLOSE_ON_ESCAPE)
{
	fIncoming = new BCheckBox(B_TRANSLATE("Also monitor incoming connections"),
		new BMessage(kMsgIncoming));
	fAutoUpdate = new BCheckBox(B_TRANSLATE("Update blocklists daily"),
		new BMessage(kMsgAutoUpdate));

	fProfiles = new BListView("profiles");
	BScrollView* profilesScroll = new BScrollView("scroll", fProfiles, 0, false, true);
	profilesScroll->SetExplicitPreferredSize(BSize(B_SIZE_UNSET,
		be_plain_font->Size() * 6));
	BButton* addProfile = new BButton(B_TRANSLATE("Add profile…"),
		new BMessage(kMsgAddProfile));
	BButton* deleteProfile = new BButton(B_TRANSLATE("Delete profile"),
		new BMessage(kMsgDeleteProfile));

	fNetworks = new BGroupLayout(B_VERTICAL, B_USE_SMALL_SPACING);
	fOtherNetworks = new BMenuField("other", B_TRANSLATE("Other networks:"),
		new BPopUpMenu("other"));

	BBox* general = box(B_TRANSLATE("General"));
	BLayoutBuilder::Group<>(general, B_VERTICAL, B_USE_SMALL_SPACING)
		.SetInsets(B_USE_DEFAULT_SPACING, B_USE_BIG_SPACING, B_USE_DEFAULT_SPACING,
			B_USE_DEFAULT_SPACING)
		.Add(fIncoming)
		.Add(fAutoUpdate);

	BBox* profiles = box(B_TRANSLATE("Profiles"));
	BLayoutBuilder::Group<>(profiles, B_VERTICAL, B_USE_SMALL_SPACING)
		.SetInsets(B_USE_DEFAULT_SPACING, B_USE_BIG_SPACING, B_USE_DEFAULT_SPACING,
			B_USE_DEFAULT_SPACING)
		.Add(note(B_TRANSLATE("Rules can apply only in a certain profile, for "
			"example stricter ones on the road. Pick the active profile in the "
			"main window.")))
		.Add(profilesScroll)
		.AddGroup(B_HORIZONTAL)
			.Add(addProfile)
			.Add(deleteProfile)
			.AddGlue()
		.End();

	BBox* networks = box(B_TRANSLATE("Profile per network"));
	BLayoutBuilder::Group<>(networks, B_VERTICAL, B_USE_SMALL_SPACING)
		.SetInsets(B_USE_DEFAULT_SPACING, B_USE_BIG_SPACING, B_USE_DEFAULT_SPACING,
			B_USE_DEFAULT_SPACING)
		.Add(note(B_TRANSLATE("When you connect to an assigned network, "
			"PowerSnitch switches the profile. You can still switch by hand; "
			"that choice lasts until the next network change.")))
		.Add(fNetworks)
		.Add(fOtherNetworks);

	BButton* factory = new BButton(B_TRANSLATE("Restore factory rules"),
		new BMessage(kMsgFactoryRules));

	BLayoutBuilder::Group<>(this, B_VERTICAL, B_USE_DEFAULT_SPACING)
		.SetInsets(B_USE_WINDOW_INSETS)
		.Add(general)
		.Add(profiles)
		.Add(networks)
		.AddGroup(B_HORIZONTAL)
			.Add(factory)
			.AddGlue()
		.End()
	.End();

	_Update();
	ResizeToPreferred();
	BRect frame = app()->Frame("settings");
	if (frame.IsValid())
		MoveTo(frame.LeftTop());
	else
		CenterOnScreen();
}


bool
SettingsWindow::QuitRequested()
{
	app()->SetFrame("settings", Frame());
	return true;
}


void
SettingsWindow::_Apply(const std::function<void(Settings&)>& change)
{
	Settings s = app()->State().settings;
	change(s);
	app()->SetSettings(s);
}


static BMenuItem*
choice_item(const char* label, uint32 what, int32 choice, const char* network,
	const char* profile, bool marked)
{
	BMessage* message = new BMessage(what);
	message->AddInt32("choice", choice);
	if (network != NULL)
		message->AddString("network", network);
	if (profile != NULL)
		message->AddString("profile", profile);
	BMenuItem* item = new BMenuItem(label, message);
	item->SetMarked(marked);
	return item;
}


void
SettingsWindow::_Update()
{
	fState = app()->State();
	const Settings& s = fState.settings;
	fIncoming->SetValue(s.monitorIncoming ? B_CONTROL_ON : B_CONTROL_OFF);
	fAutoUpdate->SetValue(s.blocklistAutoUpdate ? B_CONTROL_ON : B_CONTROL_OFF);

	while (BListItem* item = fProfiles->RemoveItem((int32)0))
		delete item;
	for (const std::string& p : s.profiles)
		fProfiles->AddItem(new BStringItem(p.c_str()));

	// the connected networks and the ones with a binding
	while (BLayoutItem* item = fNetworks->RemoveItem((int32)0)) {
		BView* view = item->View();
		delete item;
		if (view != NULL) {
			view->RemoveSelf();
			delete view;
		}
	}
	std::vector<std::pair<std::string, std::string>> networks;
	std::set<std::string> seen;
	for (const ConnectedNetwork& n : fState.networks) {
		if (seen.insert(ToLower(n.id)).second)
			networks.push_back({n.id, n.name + " " + B_TRANSLATE("(connected)")});
	}
	for (const NetworkProfile& b : s.networkProfiles) {
		if (seen.insert(ToLower(b.networkId)).second)
			networks.push_back({b.networkId, b.name.empty() ? b.networkId : b.name});
	}
	if (networks.empty()) {
		fNetworks->AddView(new BStringView("none", B_TRANSLATE("No network is connected.")));
	}
	for (const auto& network : networks) {
		const NetworkProfile* binding = NULL;
		for (const NetworkProfile& b : s.networkProfiles) {
			if (EqualsIgnoreCase(b.networkId, network.first))
				binding = &b;
		}
		BPopUpMenu* menu = new BPopUpMenu("binding");
		const char* id = network.first.c_str();
		menu->AddItem(choice_item(B_TRANSLATE("Like other networks"), kMsgBinding,
			kLikeOthers, id, NULL, binding == NULL));
		menu->AddItem(choice_item(B_TRANSLATE("No profile"), kMsgBinding, kNoProfile,
			id, NULL, binding != NULL && !binding->noSwitch && !binding->profile));
		for (const std::string& p : s.profiles) {
			menu->AddItem(choice_item(p.c_str(), kMsgBinding, kProfile, id, p.c_str(),
				binding != NULL && !binding->noSwitch && binding->profile == p));
		}
		menu->AddSeparatorItem();
		menu->AddItem(choice_item(B_TRANSLATE("Don't switch automatically"), kMsgBinding,
			kNoSwitch, id, NULL, binding != NULL && binding->noSwitch));
		menu->SetTargetForItems(this);
		BMenuField* field = new BMenuField("network", (network.second + ":").c_str(), menu);
		fNetworks->AddView(field);
	}

	BMenu* other = fOtherNetworks->Menu();
	while (BMenuItem* item = other->RemoveItem((int32)0))
		delete item;
	other->AddItem(choice_item(B_TRANSLATE("Keep the profile"), kMsgOtherNetworks,
		kLikeOthers, NULL, NULL, !s.switchOnUnknownNetwork));
	other->AddItem(choice_item(B_TRANSLATE("No profile"), kMsgOtherNetworks, kNoProfile,
		NULL, NULL, s.switchOnUnknownNetwork && !s.unknownNetworkProfile));
	for (const std::string& p : s.profiles) {
		other->AddItem(choice_item(p.c_str(), kMsgOtherNetworks, kProfile, NULL, p.c_str(),
			s.switchOnUnknownNetwork && s.unknownNetworkProfile == p));
	}
	other->SetTargetForItems(this);

	// a network more or less: fit the content
	if (GetLayout() != NULL) {
		BSize preferred = GetLayout()->PreferredSize();
		if (Bounds().Height() < preferred.height || Bounds().Width() < preferred.width) {
			ResizeTo(std::max(Bounds().Width(), preferred.width),
				std::max(Bounds().Height(), preferred.height));
		}
	}
}


void
SettingsWindow::MessageReceived(BMessage* message)
{
	switch (message->what) {
		case kMsgStateChanged:
			_Update();
			return;
		case kMsgIncoming:
			_Apply([&](Settings& s) { s.monitorIncoming = fIncoming->Value() == B_CONTROL_ON; });
			return;
		case kMsgAutoUpdate:
			_Apply([&](Settings& s) {
				s.blocklistAutoUpdate = fAutoUpdate->Value() == B_CONTROL_ON;
			});
			return;
		case kMsgAddProfile:
			(new NameWindow(this))->Show();
			return;
		case kMsgProfileNamed:
		{
			const std::string name = message->GetString("name", "");
			if (fState.settings.HasProfile(name))
				return;
			_Apply([&](Settings& s) { s.profiles.push_back(name); });
			return;
		}
		case kMsgDeleteProfile:
		{
			BStringItem* item = dynamic_cast<BStringItem*>(
				fProfiles->ItemAt(fProfiles->CurrentSelection()));
			if (item == NULL)
				return;
			const std::string name = item->Text();
			int used = 0;
			for (const Rule& r : fState.rules)
				used += r.profile == name;
			if (used > 0) {
				BString text = plural(B_TRANSLATE("{0, plural, one{# rule applies "
					"only in the profile \"%name%\". Deleting the profile turns it "
					"into a rule for all profiles.} other{# rules apply only in the "
					"profile \"%name%\". Deleting the profile turns them into rules "
					"for all profiles.}}"), used);
				text.ReplaceFirst("%name%", name.c_str());
				BAlert* alert = new BAlert(B_TRANSLATE("Delete profile"), text,
					B_TRANSLATE("Cancel"), B_TRANSLATE("Delete profile"), NULL,
					B_WIDTH_AS_USUAL, B_WARNING_ALERT);
				alert->SetShortcut(0, B_ESCAPE);
				if (alert->Go() != 1)
					return;
				std::vector<Rule> rules = app()->State().rules;
				for (Rule& r : rules) {
					if (r.profile == name)
						r.profile.reset();
				}
				app()->SetRules(rules);
			}
			_Apply([&](Settings& s) {
				s.profiles.erase(std::remove(s.profiles.begin(), s.profiles.end(), name),
					s.profiles.end());
				for (NetworkProfile& b : s.networkProfiles) {
					if (b.profile == name)
						b.profile.reset();
				}
				if (s.unknownNetworkProfile == name)
					s.unknownNetworkProfile.reset();
			});
			return;
		}
		case kMsgBinding:
		{
			const std::string id = message->GetString("network", "");
			const int32 choice = message->GetInt32("choice", kLikeOthers);
			std::string name = id;
			for (const ConnectedNetwork& n : fState.networks) {
				if (EqualsIgnoreCase(n.id, id))
					name = n.name;
			}
			for (const NetworkProfile& b : fState.settings.networkProfiles) {
				if (EqualsIgnoreCase(b.networkId, id) && !b.name.empty())
					name = b.name;
			}
			std::optional<NetworkProfile> binding;
			if (choice != kLikeOthers) {
				NetworkProfile b;
				b.networkId = id;
				b.name = name;
				b.noSwitch = choice == kNoSwitch;
				if (choice == kProfile)
					b.profile = message->GetString("profile", "");
				binding = b;
			}
			_Apply([&](Settings& s) { NetworkProfiles::SetBinding(s, id, binding); });
			return;
		}
		case kMsgOtherNetworks:
		{
			const int32 choice = message->GetInt32("choice", kLikeOthers);
			_Apply([&](Settings& s) {
				s.switchOnUnknownNetwork = choice != kLikeOthers;
				s.unknownNetworkProfile.reset();
				if (choice == kProfile)
					s.unknownNetworkProfile = message->GetString("profile", "");
			});
			return;
		}
		case kMsgFactoryRules:
		{
			std::vector<Rule> rules = FactoryRules::Create();
			for (const Rule& r : app()->State().rules) {
				if (!r.factory)
					rules.push_back(r);
			}
			app()->SetRules(rules);
			return;
		}
	}
	BWindow::MessageReceived(message);
}
