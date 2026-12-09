# -*- coding: utf-8 -*-
# Ambiente simulado do NVDA para rodar o plugin FORA do NVDA: troca wx, gui,
# ui, addonHandler, config etc. por stubs, e poe a raiz do complemento no
# sys.path. Usado pelos scripts desta pasta (ver tests/test_plugin_scripts.py).
import sys, types, builtins
from unittest import mock
builtins._ = lambda s: s
M = mock.MagicMock
msgs = []
class GP:
    def __init__(self, *a, **k): pass
def mod(name, **kw):
    m = types.ModuleType(name); m.__dict__.update(kw); sys.modules[name] = m; return m
wx = M(); wx.CallAfter = lambda f, *a, **k: f(*a, **k); sys.modules["wx"] = wx
mod("ui", message=lambda m, *a, **k: msgs.append(m))
for n in ["gui","tones","addonHandler","globalVars","gui.settingsDialogs","gui.guiHelper","gui.nvdaControls","logHandler","api","controlTypes","queueHandler","core","speech","braille","winUser","versionInfo","keyboardHandler","inputCore","characterProcessing","wx.lib","wx.adv"]:
    sys.modules[n] = M()
sys.modules["addonHandler"].initTranslation = lambda: None
mod("globalPluginHandler", GlobalPlugin=GP)
mod("scriptHandler", script=lambda *a, **k: (lambda f: f))
class Conf(dict): spec = {}
mod("config", conf=Conf({"networkTools": {"monitorInterval": 10, "monitorLatencyLimit": 0, "monitorStatsWindow": 5, "hiddenMenus": [], "ifacesOnlyActive": False, "hiddenIfaces": [], "monitorAutoStart": False, "commandLog": True, "soundProgressBeeps": True, "soundProgressSpeech": True, "soundTracertBeep": True, "selectedInterface": ""}}), post_configProfileSwitch=M(), pre_configSave=M(), post_configReset=M())
sys.modules["gui"].settingsDialogs = sys.modules["gui.settingsDialogs"]
sys.modules["gui.settingsDialogs"].NVDASettingsDialog = M()
import os
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT); sys.path.insert(0, ROOT + "/globalPlugins")
