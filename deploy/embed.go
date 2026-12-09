package deploy

import _ "embed"

//go:embed proxy-guard.service
var SystemdUnit []byte

//go:embed sing-box.logrotate
var SingBoxLogrotate []byte
