// Settings: general switches, profiles, profile per network, factory rules
// (SnitchBox's settings tab). Changes apply at once.
#pragma once

#include <Window.h>

#include "ServerLink.h"

class BCheckBox;
class BGroupLayout;
class BListView;
class BMenuField;

class SettingsWindow : public BWindow {
public:
	SettingsWindow();

	void MessageReceived(BMessage* message) override;
	bool QuitRequested() override;

private:
	void _Update();
	void _Apply(const std::function<void(ps::Settings&)>& change);

	AppState fState;
	BCheckBox* fIncoming;
	BCheckBox* fAutoUpdate;
	BListView* fProfiles;
	BGroupLayout* fNetworks;
	BMenuField* fOtherNetworks;
};
