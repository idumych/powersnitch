#include "AlertWindow.h"

#include <Box.h>
#include <Button.h>
#include <Catalog.h>
#include <GroupView.h>
#include <LayoutBuilder.h>
#include <MenuField.h>
#include <MenuItem.h>
#include <PopUpMenu.h>
#include <RadioButton.h>
#include <Screen.h>
#include <StringView.h>
#include <TextView.h>

#include "App.h"
#include "ProgramIcon.h"
#include "Text.h"

#undef B_TRANSLATION_CONTEXT
#define B_TRANSLATION_CONTEXT "AlertWindow"

using namespace ps;

enum {
	kMsgAllow	= 'allw',
	kMsgDeny	= 'deny'
};

// as in SnitchBox: the next alert starts with the last choice
static AlertScope sLastScope = AlertScope::AnyConnection;
static AlertLifetime sLastLifetime = AlertLifetime::Forever;


static BString
format(const char* text, const std::string& a0, const std::string& a1 = "")
{
	BString s(text);
	s.ReplaceFirst("%1", a0.c_str());
	s.ReplaceFirst("%2", a1.c_str());
	return s;
}


// a text view that looks like a label and wraps
static BTextView*
wrapping_label(const char* text, const BFont* font = be_plain_font)
{
	BTextView* view = new BTextView("text");
	view->SetText(text);
	view->MakeEditable(false);
	view->MakeSelectable(false);
	view->SetWordWrap(true);
	view->SetStylable(true);
	view->SetFontAndColor(font);
	view->SetViewUIColor(B_PANEL_BACKGROUND_COLOR);
	view->SetLowUIColor(B_PANEL_BACKGROUND_COLOR);
	rgb_color text_color = ui_color(B_PANEL_TEXT_COLOR);
	view->SetFontAndColor(font, B_FONT_ALL, &text_color);
	view->SetInsets(0, 0, 0, 0);
	return view;
}


AlertWindow::AlertWindow(const PendingAlert& alert, int32 stackIndex)
	:
	BWindow(BRect(0, 0, 100, 100), "", B_TITLED_WINDOW_LOOK,
		B_FLOATING_ALL_WINDOW_FEEL,
		B_NOT_ZOOMABLE | B_NOT_MINIMIZABLE | B_NOT_RESIZABLE
			| B_AUTO_UPDATE_SIZE_LIMITS | B_ASYNCHRONOUS_CONTROLS),
	fAlert(alert),
	fCanRemember(AlertRules::CanRemember(alert.connection)),
	fAnswered(false)
{
	const Connection& c = fAlert.connection;
	const bool outgoing = c.direction == Direction::Outgoing;
	const bool named = !c.hostnames.empty();
	const std::string port = std::to_string(c.port);
	const std::string proto = c.protocol == Proto::Tcp ? "TCP" : "UDP";
	const std::string program = c.ProcessName();
	SetTitle(format(B_TRANSLATE("%1 – PowerSnitch"), program));

	const float unit = be_plain_font->Size() / 12.0f;
	ProgramIconView* icon = new ProgramIconView(roundf(48 * unit));
	icon->SetPath(c.processPath);

	BFont titleFont(be_bold_font);
	titleFont.SetSize(be_bold_font->Size() * 1.4f);
	BStringView* name = new BStringView("name", program.c_str());
	name->SetFont(&titleFont);

	BString summary = outgoing
		? format(B_TRANSLATE("wants to connect to %1 on port %2."), c.Host(),
			port + " (" + proto + ")")
		: format(B_TRANSLATE("wants to accept a connection from %1 on port %2."),
			c.Host(), port + " (" + proto + ")");
	BTextView* summaryView = wrapping_label(summary.String());

	// details
	BBox* details = new BBox("details");
	details->SetLabel(B_TRANSLATE("Details"));
	BGridLayout* grid = BLayoutBuilder::Grid<>(B_USE_SMALL_SPACING, B_USE_SMALL_SPACING)
		.SetInsets(B_USE_SMALL_INSETS, B_USE_DEFAULT_SPACING, B_USE_SMALL_INSETS,
			B_USE_SMALL_INSETS);
	auto addRow = [&](int32 row, const char* label, const std::string& value) {
		BStringView* key = new BStringView("key", label);
		key->SetHighUIColor(B_PANEL_TEXT_COLOR, B_DARKEN_1_TINT);
		BStringView* text = new BStringView("value", value.c_str());
		text->SetExplicitMaxSize(BSize(B_SIZE_UNLIMITED, B_SIZE_UNSET));
		text->SetTruncation(B_TRUNCATE_MIDDLE);
		grid->AddView(key, 0, row);
		grid->AddView(text, 1, row);
	};
	addRow(0, B_TRANSLATE("Address:"), c.remote.ToString());
	addRow(1, B_TRANSLATE("Program:"), c.processPath.empty()
		? std::string(B_TRANSLATE("unknown")) : c.processPath);
	if (c.hostnames.size() > 1) {
		std::string others;
		for (size_t i = 1; i < c.hostnames.size(); i++)
			others += (others.empty() ? "" : ", ") + c.hostnames[i];
		addRow(2, B_TRANSLATE("Other names:"), others);
	}
	details->AddChild(grid->View());

	// what the decision applies to
	BStringView* appliesTo = new BStringView("applies", B_TRANSLATE("The decision applies to:"));
	appliesTo->SetFont(be_bold_font);
	BGroupView* scopes = new BGroupView(B_VERTICAL, 0);
	auto addScope = [&](AlertScope scope, const BString& text) {
		BRadioButton* button = new BRadioButton(text.String(), NULL);
		button->SetEnabled(fCanRemember);
		scopes->GroupLayout()->AddView(button);
		fScopes.push_back({scope, button});
	};
	addScope(AlertScope::AnyConnection, B_TRANSLATE("Any connection"));
	addScope(AlertScope::Port, format(B_TRANSLATE("Only port %1"), port));
	if (named) {
		const std::string domain = AlertRules::DomainOf(c.hostnames[0]);
		addScope(AlertScope::Domain, outgoing
			? format(B_TRANSLATE("Only domain %1"), domain)
			: format(B_TRANSLATE("Only from domain %1"), domain));
		addScope(AlertScope::DomainAndPort, outgoing
			? format(B_TRANSLATE("Only domain %1 and port %2"), domain, port)
			: format(B_TRANSLATE("Only from domain %1 and port %2"), domain, port));
	}
	addScope(AlertScope::Host, outgoing
		? format(B_TRANSLATE("Only %1"), c.Host())
		: format(B_TRANSLATE("Only from %1"), c.Host()));
	addScope(AlertScope::HostAndPort, outgoing
		? format(B_TRANSLATE("Only %1 and port %2"), c.Host(), port)
		: format(B_TRANSLATE("Only from %1 and port %2"), c.Host(), port));
	// the last scope; a domain one falls back to the host (no domain without
	// a host name), never to the widest scope
	AlertScope wanted = sLastScope;
	if (!named && wanted == AlertScope::Domain)
		wanted = AlertScope::Host;
	else if (!named && wanted == AlertScope::DomainAndPort)
		wanted = AlertScope::HostAndPort;
	bool marked = false;
	for (auto& scope : fScopes) {
		if (scope.first == wanted) {
			scope.second->SetValue(B_CONTROL_ON);
			marked = true;
		}
	}
	if (!marked)
		fScopes[0].second->SetValue(B_CONTROL_ON);

	BPopUpMenu* lifetimes = new BPopUpMenu("lifetime");
	for (int i = 0; i <= (int)AlertLifetime::Forever; i++) {
		BMenuItem* item = new BMenuItem(AlertRules::Title((AlertLifetime)i).c_str(), NULL);
		lifetimes->AddItem(item);
		// without a known program the answer only applies to this attempt
		item->SetMarked(fCanRemember ? i == (int)sLastLifetime : i == 0);
		item->SetEnabled(fCanRemember || i == 0);
	}
	fLifetime = new BMenuField("lifetime", B_TRANSLATE("Lifetime:"), lifetimes);

	BButton* allow = new BButton("allow", B_TRANSLATE("Allow"), new BMessage(kMsgAllow));
	BButton* deny = new BButton("deny", B_TRANSLATE("Deny"), new BMessage(kMsgDeny));
	// the safest choice is the default, and the rightmost
	deny->MakeDefault(true);

	fWaiting = new BStringView("waiting", "");
	fWaiting->SetHighUIColor(B_PANEL_TEXT_COLOR, B_DARKEN_1_TINT);
	fWaiting->SetAlignment(B_ALIGN_CENTER);

	BLayoutBuilder::Group<>(this, B_VERTICAL, B_USE_DEFAULT_SPACING)
		.SetInsets(B_USE_WINDOW_INSETS)
		.AddGroup(B_HORIZONTAL, B_USE_DEFAULT_SPACING)
			.AddGroup(B_VERTICAL, 0)
				.Add(icon)
				.AddGlue()
			.End()
			.AddGroup(B_VERTICAL, B_USE_SMALL_SPACING)
				.Add(name)
				.Add(summaryView)
			.End()
		.End()
		.Add(details)
		.Add(appliesTo)
		.Add(scopes)
		.Add(fLifetime)
		.Add(fCanRemember ? (BView*)new BView("nothing", 0)
			: (BView*)wrapping_label(B_TRANSLATE("The program behind this "
				"connection isn't known, so the answer only applies to this "
				"attempt: a rule without a program would apply to every program.")))
		.AddGroup(B_HORIZONTAL)
			.AddGlue()
			.Add(allow)
			.Add(deny)
		.End()
		.Add(fWaiting)
	.End();

	// SnitchBox's alert is 560 units wide
	summaryView->SetExplicitMinSize(BSize(380 * unit, B_SIZE_UNSET));
	_UpdateWaiting();

	CenterOnScreen();
	MoveBy(stackIndex * 24, stackIndex * 24);
}


void
AlertWindow::_UpdateWaiting()
{
	const size_t waiting = fAlert.requests.size();
	if (waiting > 1) {
		fWaiting->SetText(plural(B_TRANSLATE("{0, plural, one{# connection is "
			"waiting for the answer.} other{# connections are waiting for the "
			"answer.}}"), waiting));
	} else
		fWaiting->SetText("");
}


void
AlertWindow::_Answer(bool allow)
{
	AlertScope scope = AlertScope::AnyConnection;
	for (auto& s : fScopes) {
		if (s.second->Value() == B_CONTROL_ON)
			scope = s.first;
	}
	const int32 lifetime = fLifetime->Menu()->IndexOf(fLifetime->Menu()->FindMarked());
	if (fCanRemember) {
		sLastScope = scope;
		sLastLifetime = (AlertLifetime)lifetime;
	}
	app()->Link().Resolve(fAlert.id, allow, (int32)scope, lifetime < 0 ? 0 : lifetime);
	fAnswered = true;
	QuitRequested();
	Quit();
}


void
AlertWindow::MessageReceived(BMessage* message)
{
	switch (message->what) {
		case kMsgAllow:
			_Answer(true);
			return;
		case kMsgDeny:
			_Answer(false);
			return;
		case kMsgAnsweredElsewhere:
			// Quit() skips QuitRequested(): tell the app here
			fAnswered = true;
			QuitRequested();
			Quit();
			return;
		case kMsgStateChanged:
		{
			for (const PendingAlert& a : app()->State().alerts) {
				if (a.id == fAlert.id && a.requests.size() != fAlert.requests.size()) {
					fAlert.requests = a.requests;
					_UpdateWaiting();
				}
			}
			return;
		}
	}
	BWindow::MessageReceived(message);
}


bool
AlertWindow::QuitRequested()
{
	// the close box: deny this attempt, keep no rule
	if (!fAnswered)
		app()->Link().Resolve(fAlert.id, false, 0, (int32)AlertLifetime::Once);
	BMessage closed(kMsgAlertClosed);
	closed.AddInt64("alert", fAlert.id);
	be_app->PostMessage(&closed);
	return true;
}
