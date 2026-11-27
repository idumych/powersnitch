// A program's Tracker icon, sized from the font.
#pragma once

#include <Bitmap.h>
#include <View.h>

#include <string>

// The icon of the file at path (or the generic application icon), size px.
BBitmap* program_icon(const std::string& path, float size);

class ProgramIconView : public BView {
public:
	ProgramIconView(float size);
	~ProgramIconView();

	void SetPath(const std::string& path);
	void Draw(BRect updateRect) override;
	BSize MinSize() override;
	BSize MaxSize() override;

private:
	float fSize;
	BBitmap* fIcon;
};
