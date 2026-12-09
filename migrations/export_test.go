package migrations

// ApplyThrough runs the migrations up to and including one version, for upgrade tests.
var ApplyThrough = apply

// AppGrantIntent is thesada_app's grant intent from the migrations before the role split.
var AppGrantIntent = appGrantIntentEmbedded
