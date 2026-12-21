package analysis

import "testing"

func TestClassifyLibraryOrigin(t *testing.T) {
	cases := []struct {
		url, root string
		want      string
		framework bool
	}{
		{"", "", "unknown", false},
		{"dart:core", "", "sdk", true},
		{"dart:_http", "", "sdk", true},
		{"package:flutter/widgets.dart", "", "pkg", true},
		{"package:flutter_test/flutter_test.dart", "", "pkg", true},
		{"package:flutter_localizations/src/x.dart", "", "pkg", true},
		{"package:flutter_driver/driver.dart", "", "pkg", true},
		{"package:flutter_web_plugins/a.dart", "", "pkg", true},
		{"package:sky_engine/core.dart", "", "pkg", true},
		// A pub package whose name merely starts with "flutter_" is not the SDK.
		{"package:flutter_application_1/main.dart", "", "app", false},
		{"package:flutter_shop/cart.dart", "", "app", false},
		{"package:flutter_secure_storage/a.dart", "", "app", false},
		// Third-party packages the SDK ships with are "pkg" for origin queries
		// but are not framework code.
		{"package:collection/collection.dart", "", "pkg", false},
		{"package:vector_math/vector_math_64.dart", "", "pkg", false},
		{"package:my_app/main.dart", "", "app", false},
		{"file:///x/main.dart", "", "app", false},
		// The root library's package is always the app, even when its name
		// collides with a package the classifier would otherwise call "pkg".
		{"package:collection/main.dart", "collection", "app", false},
		{"package:my_app/b.dart", "my_app", "app", false},
	}
	for _, tc := range cases {
		if got := ClassifyLibraryOrigin(tc.url, tc.root); got != tc.want {
			t.Errorf("ClassifyLibraryOrigin(%q, %q) = %q, want %q", tc.url, tc.root, got, tc.want)
		}
		if got := IsFrameworkLibraryURL(tc.url); got != tc.framework {
			t.Errorf("IsFrameworkLibraryURL(%q) = %v, want %v", tc.url, got, tc.framework)
		}
	}
}

func TestRootPackageFromMainLibraries(t *testing.T) {
	cases := []struct {
		name string
		urls []string
		want string
	}{
		{"single", []string{"package:flutter_application_1/main.dart"}, "flutter_application_1"},
		{"sdk mains ignored", []string{"dart:core", "package:app/main.dart"}, "app"},
		{"ambiguous", []string{"package:a/main.dart", "package:b/main.dart"}, ""},
		{"same package twice", []string{"package:a/main.dart", "package:a/other.dart"}, "a"},
		{"none", nil, ""},
		{"file url has no package", []string{"file:///x/main.dart"}, ""},
	}
	for _, tc := range cases {
		if got := RootPackage(tc.urls); got != tc.want {
			t.Errorf("%s: RootPackage(%v) = %q, want %q", tc.name, tc.urls, got, tc.want)
		}
	}
}
