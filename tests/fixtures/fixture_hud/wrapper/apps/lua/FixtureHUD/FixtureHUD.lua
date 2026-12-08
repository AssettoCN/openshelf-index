-- An example documentation comment mentions os.execute() and is ignored.
local documentation = "https://example.invalid/"
function script.windowMain()
  ui.text(documentation)
end
function script.openDocumentation()
  os.openURL(documentation)
end
