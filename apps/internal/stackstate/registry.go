package stackstate

import (
	"errors"
	"os"
	"regexp"
	"strings"
)

var userName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
var secretPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var datePattern = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)

func LoadAccounts(path string) ([]Account, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("private registry must be a regular file")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseAccounts(string(raw))
}

func ParseAccounts(raw string) ([]Account, error) {
	var accounts []Account
	names, logins, tokens := map[string]bool{}, map[string]bool{}, map[string]bool{}
	active := false
	for row := range strings.SplitSeq(strings.TrimSuffix(raw, "\n"), "\n") {
		a := ParseAccount(row)
		if a.FieldCount != 3 && a.FieldCount != 5 && a.FieldCount != 6 && a.FieldCount != 7 || a.FieldCount != 3 && a.Status != "enabled" && a.Status != "disabled" || !userName.MatchString(a.Name) || !loginPattern.MatchString(a.Login) || !secretPattern.MatchString(a.Password) || a.Created != "" && !datePattern.MatchString(a.Created) || a.Token != "" && !secretPattern.MatchString(a.Token) {
			return nil, errors.New("invalid user registry row")
		}
		if names[a.Name] || logins[a.Login] || a.Token != "" && tokens[a.Token] {
			return nil, errors.New("duplicate user registry identity")
		}
		if a.FieldCount == 7 {
			seen := map[string]bool{}
			for id := range strings.SplitSeq(a.Routes, ",") {
				if !routeID.MatchString(id) || seen[id] {
					return nil, errors.New("invalid or duplicate allowed route")
				}
				seen[id] = true
			}
		}
		names[a.Name], logins[a.Login], tokens[a.Token] = true, true, true
		active = active || a.Enabled()
		accounts = append(accounts, a)
	}
	if !active {
		return nil, errors.New("Keep at least one enabled user")
	}
	return accounts, nil
}

func FindAccount(accounts []Account, name string) (Account, error) {
	for _, a := range accounts {
		if a.Name == name {
			return a, nil
		}
	}
	return Account{}, errors.New("Unknown user: " + name)
}
