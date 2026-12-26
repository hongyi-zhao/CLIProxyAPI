package registry

import (
	"slices"
	"testing"
)

// An unlisted model is routable but appears in no list, until an upstream that
// does list it joins.
func TestUnlistedModelsAreRoutableButNotOffered(t *testing.T) {
	r := newTestModelRegistry()
	r.RegisterClient("account", "codex", []*ModelInfo{{ID: "gpt-listed"}, {ID: "gpt-image-x", Unlisted: true}})
	offered := func() map[string]bool {
		lists := map[string]bool{}
		contains := func(infos []*ModelInfo) bool {
			return slices.ContainsFunc(infos, func(m *ModelInfo) bool { return m.ID == "gpt-image-x" })
		}
		catalog := func(entries []AvailableModelCatalogEntry) (infos []*ModelInfo) {
			for _, entry := range entries {
				infos = append(infos, entry.Info)
			}
			return infos
		}
		lists["models"] = slices.ContainsFunc(r.GetAvailableModels("openai"), func(m map[string]any) bool { return m["id"] == "gpt-image-x" })
		lists["infos"] = contains(r.GetAvailableModelInfos())
		lists["catalog"] = contains(catalog(r.GetAvailableModelCatalog()))
		lists["codex catalog"] = contains(catalog(r.GetAvailableModelCatalogByProvider("codex")))
		lists["codex models"] = contains(r.GetAvailableModelsByProvider("codex"))
		return lists
	}
	for name, got := range offered() {
		if got {
			t.Errorf("%s offers an unlisted model", name)
		}
	}
	if len(r.GetAvailableModels("openai")) != 1 || !r.ClientSupportsModel("account", "gpt-image-x") || !slices.Contains(r.GetModelProviders("gpt-image-x"), "codex") {
		t.Fatal("the unlisted model is not routable, or the listed one is missing")
	}

	r.RegisterClient("key", "codex", []*ModelInfo{{ID: "gpt-image-x"}})
	for name, got := range offered() {
		if !got {
			t.Errorf("%s hides a model that one upstream lists", name)
		}
	}
	r.UnregisterClient("key")
	for name, got := range offered() {
		if got {
			t.Errorf("%s still offers the model after that upstream left", name)
		}
	}
}
