#include "ProgramIcon.h"

#include <Entry.h>
#include <IconUtils.h>
#include <MimeType.h>
#include <NodeInfo.h>

#include <map>
#include <mutex>


static BBitmap*
load_icon(const std::string& path, float size)
{
	BBitmap* icon = new BBitmap(BRect(0, 0, size - 1, size - 1), B_RGBA32);
	entry_ref ref;
	if (!path.empty() && get_ref_for_path(path.c_str(), &ref) == B_OK
		&& BNodeInfo::GetTrackerIcon(&ref, icon, (icon_size)(int)size) == B_OK)
		return icon;
	// gone, or unknown: the generic application icon
	BMimeType type(B_APP_MIME_TYPE);
	uint8* data = NULL;
	size_t dataSize = 0;
	if (type.GetIcon(&data, &dataSize) == B_OK
		&& BIconUtils::GetVectorIcon(data, dataSize, icon) == B_OK) {
		delete[] data;
		return icon;
	}
	delete[] data;
	delete icon;
	return NULL;
}


BBitmap*
program_icon(const std::string& path, float size)
{
	// the Network monitor redraws its program list every second: read each
	// icon from disk once (a few dozen programs)
	// Never destroyed: a BBitmap deleted by a static destructor at exit
	// needs the app_server connection, which is gone by then (a crash).
	static std::mutex lock;
	static auto& cache = *new std::map<std::pair<std::string, float>, BBitmap*>;
	std::lock_guard<std::mutex> _(lock);
	auto found = cache.find({path, size});
	if (found == cache.end())
		found = cache.emplace(std::make_pair(path, size), load_icon(path, size)).first;
	return found->second != NULL ? new BBitmap(found->second) : NULL;
}


ProgramIconView::ProgramIconView(float size)
	:
	BView("icon", B_WILL_DRAW),
	fSize(size),
	fIcon(NULL)
{
	SetDrawingMode(B_OP_ALPHA);
	SetViewUIColor(B_PANEL_BACKGROUND_COLOR);
}


ProgramIconView::~ProgramIconView()
{
	delete fIcon;
}


void
ProgramIconView::SetPath(const std::string& path)
{
	delete fIcon;
	fIcon = program_icon(path, fSize);
	Invalidate();
}


void
ProgramIconView::Draw(BRect /*updateRect*/)
{
	if (fIcon != NULL)
		DrawBitmap(fIcon, BPoint(0, 0));
}


BSize
ProgramIconView::MinSize()
{
	return BSize(fSize - 1, fSize - 1);
}


BSize
ProgramIconView::MaxSize()
{
	return MinSize();
}
