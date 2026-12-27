#pragma once

class DisplayDriver;
class Print;
class RadioLibWrapper;
class NodePrefs;

namespace nodus {

void printIdentity(Print& out, const NodePrefs& prefs);
void renderIdentity(DisplayDriver& display, const NodePrefs& prefs, bool powering_off);
bool handleLocalCommand(Print& out, const char* command, const NodePrefs& prefs,
                        const RadioLibWrapper& radio);
void pollObserver();

}  // namespace nodus
