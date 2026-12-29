package provider

import "testing"

func init() {
	// Mock token endpoints need distinct app IDs even on machines without Google credentials.
	geminiApp.clientID, geminiApp.clientSecret = "gemini-test", "test-only"
	antigravityApp.clientID, antigravityApp.clientSecret = "antigravity-test", "test-only"
}

func TestGoogleOAuthRequiresBothFields(t *testing.T) {
	for _, app := range []googleApp{{}, {clientID: "id"}, {clientSecret: "secret"}} {
		if app.checkOAuth() == nil {
			t.Fatal("accepted incomplete OAuth configuration")
		}
	}
	if geminiApp.checkOAuth() != nil || antigravityApp.checkOAuth() != nil {
		t.Fatal("rejected configured clients")
	}
}
