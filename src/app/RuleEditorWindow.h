// Editing one rule (SnitchBox's RuleEditorWindow).
#pragma once

#include <Window.h>

#include "Model.h"

class BCheckBox;
class BFilePanel;
class BMenuField;
class BRadioButton;
class BTextControl;

class RuleEditorWindow : public BWindow {
public:
	// isNew: the rule is added on Save, else the rule with its id replaced
	RuleEditorWindow(const ps::Rule& rule, bool isNew);
	~RuleEditorWindow();

	void MessageReceived(BMessage* message) override;

private:
	void _UpdateTargets();
	bool _Save();

	ps::Rule fRule;
	bool fNew;
	BRadioButton* fAllow;
	BRadioButton* fDeny;
	BTextControl* fProcess;
	BMenuField* fDirection;
	BMenuField* fRemote;
	BTextControl* fTargets;
	BTextControl* fPorts;
	BMenuField* fProtocol;
	BMenuField* fLifetime;
	BMenuField* fProfile;
	BCheckBox* fHighPriority;
	BTextControl* fNotes;
	BFilePanel* fPanel;
};
