package main

import (
	"embed"
	"io/fs"
	"log"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"

	"homevault/internal/auth"
	"homevault/internal/config"
)

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	cfgMgr, err := config.NewManager("")
	if err != nil {
		log.Fatalf("failed to initialize HomeVault configuration: %v", err)
	}

	subFS, err := fs.Sub(assets, "frontend/dist")
	if err != nil {
		log.Fatalf("failed to load embedded frontend assets: %v", err)
	}

	sessions := auth.NewSessionManager(auth.DefaultSessionTTL)
	app := NewApp(cfgMgr, sessions, subFS)

	err = wails.Run(&options.App{
		Title:     "HomeVault Desktop Control",
		Width:     1040,
		Height:    740,
		MinWidth:  840,
		MinHeight: 620,
		AssetServer: &assetserver.Options{
			Assets: assets,
		},
		BackgroundColour: &options.RGBA{R: 15, G: 23, B: 42, A: 1},
		OnStartup:        app.startup,
		OnShutdown:       app.shutdown,
		Bind: []interface{}{
			app,
		},
		Windows: &windows.Options{
			WebviewIsTransparent: false,
			WindowIsTranslucent:  false,
			DisableWindowIcon:    false,
			Theme:                windows.SystemDefault,
		},
	})

	if err != nil {
		log.Fatalf("HomeVault desktop window error: %v", err)
	}
}
