// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package schema

import (
	"slices"
	"strings"
)

// companySlugs names well-known companies. Nobody founds an organization under one by
// self-service, because it would read as that company's own. A SuperAdmin creates it for
// the company when the company is a customer, which is why these are not in reservedSlugs:
// that table is refused to everyone and is never given an issuer.
//
// One sorted list of lowercase letters and digits; CompanySlug ignores hyphens.
var companySlugs = []string{
	"3m", "abbott", "abbvie", "accenture", "activision", "adidas", "adobe", "adp", "aetna",
	"affirm", "airbnb", "airbus", "akamai", "aldi", "algolia", "alibaba", "allianz", "allstate",
	"alphabet", "amazon", "amd", "americanairlines", "americanexpress", "amex", "amgen",
	"anthropic", "apple", "arm", "asana", "asus", "atlassian", "att", "auth0", "autodesk", "aws",
	"axa", "azure", "baidu", "bankofamerica", "barclays", "bayer", "berkshirehathaway", "bestbuy",
	"binance", "bitbucket", "blackrock", "blackstone", "bloomberg", "bmw", "bnpparibas", "boeing",
	"bosch", "bp", "broadcom", "bytedance", "canva", "capitalone", "cardinalhealth", "cargill",
	"caterpillar", "centene", "charlesschwab", "chevron", "chrysler", "cigna", "cisco", "citi",
	"citibank", "citigroup", "cloudflare", "cnn", "cocacola", "cohere", "coinbase", "comcast",
	"confluent", "conocophillips", "costco", "coursera", "crowdstrike", "cursor", "cvs",
	"databricks", "datadog", "dell", "deloitte", "deltaairlines", "deutschebank", "dhl",
	"digitalocean", "discord", "disney", "docker", "docusign", "doordash", "dropbox", "duolingo",
	"dupont", "ebay", "elastic", "elevenlabs", "elililly", "equifax", "ericsson", "exxon",
	"exxonmobil", "ey", "facebook", "fanniemae", "fedex", "fidelity", "figma", "ford",
	"freddiemac", "fujitsu", "generalelectric", "generalmotors", "github", "gitlab", "gmail",
	"godaddy", "goldmansachs", "google", "grafana", "grammarly", "hashicorp", "heroku",
	"hewlettpackard", "hitachi", "homedepot", "honda", "honeywell", "hp", "hpe", "hsbc", "huawei",
	"hubspot", "huggingface", "humana", "hyundai", "ibm", "icloud", "ikea", "instacart",
	"instagram", "intel", "intuit", "jetbrains", "johnsonandjohnson", "johnsonjohnson",
	"jpmorgan", "jpmorganchase", "kaiserpermanente", "kpmg", "kraken", "kroger", "langchain",
	"lenovo", "lg", "linkedin", "linode", "lockheedmartin", "lowes", "lyft", "marriott",
	"mastercard", "mcdonalds", "mckesson", "mckinsey", "medtronic", "mercadolibre",
	"mercedesbenz", "merck", "meta", "metlife", "microsoft", "midjourney", "mistral", "mistralai",
	"mongodb", "moodys", "morganstanley", "mozilla", "netapp", "netflix", "netlify", "newrelic",
	"nike", "nintendo", "nokia", "northropgrumman", "notion", "novartis", "npm", "nvidia", "okta",
	"openai", "openrouter", "oracle", "outlook", "pagerduty", "palantir", "paloaltonetworks",
	"panasonic", "paypal", "pepsi", "pepsico", "perplexity", "pfizer", "philips", "pinterest",
	"plaid", "porsche", "postman", "proctergamble", "prudential", "pwc", "pypi", "qualcomm",
	"quora", "rackspace", "raytheon", "reddit", "redhat", "replicate", "replit", "revolut",
	"rivian", "robinhood", "roblox", "roche", "salesforce", "samsung", "sap", "schwab",
	"sendgrid", "sentry", "servicenow", "shell", "shopify", "siemens", "snapchat", "snowflake",
	"softbank", "sony", "spacex", "splunk", "spotify", "squarespace", "stabilityai",
	"stackoverflow", "starbucks", "statefarm", "stripe", "supabase", "sysco", "target",
	"telegram", "tencent", "tesla", "thomsonreuters", "tiktok", "tmobile", "toyota", "trello",
	"twilio", "twitch", "twitter", "uber", "ubisoft", "underarmour", "unilever", "unitedairlines",
	"unitedhealth", "unitedhealthcare", "unitedhealthgroup", "ups", "usbank", "usps", "valero",
	"venmo", "vercel", "verizon", "visa", "vmware", "volkswagen", "volvo", "walgreens", "walmart",
	"warnerbros", "wellsfargo", "whatsapp", "wikipedia", "windsurf", "wix", "wordpress",
	"workday", "xai", "xerox", "xfinity", "yahoo", "youtube", "zendesk", "zillow", "zoom",
	"zscaler",
}

// companySuffixes are the words that still leave a company's name reading as the company.
var companySuffixes = []string{
	"admin", "billing", "corp", "help", "hq", "inc", "llc", "official", "security", "support", "team",
}

// CompanySlug reports whether name reads as a well-known company: its name, however
// hyphenated, alone, numbered (github2) or followed by a word such as support.
func CompanySlug(name string) bool {
	s := strings.ReplaceAll(name, "-", "")
	is := func(s string) bool {
		_, found := slices.BinarySearch(companySlugs, s)
		return found
	}
	if is(s) {
		return true
	}
	s = strings.TrimRight(s, "0123456789")
	if is(s) {
		return true
	}
	for _, w := range companySuffixes {
		if rest, ok := strings.CutSuffix(s, w); ok && is(rest) {
			return true
		}
	}
	return false
}
