// The window that asks about a new connection (SnitchBox's AlertWindow).
#pragma once

#include <Window.h>

#include <vector>

#include "Engine.h"
#include "RuleSet.h"

class BMenuField;
class BRadioButton;
class BStringView;
class BTextView;

class AlertWindow : public BWindow {
public:
	enum { kMsgAnsweredElsewhere = 'anel' };

	AlertWindow(const ps::PendingAlert& alert, int32 stackIndex);

	void MessageReceived(BMessage* message) override;
	bool QuitRequested() override;

private:
	void _Answer(bool allow);
	void _UpdateWaiting();

	ps::PendingAlert fAlert;
	bool fCanRemember;
	std::vector<std::pair<ps::AlertScope, BRadioButton*>> fScopes;
	BMenuField* fLifetime;
	BStringView* fWaiting;
	bool fAnswered;
};
