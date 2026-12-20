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

// Account represents a stored account, including legacy three-field rows.
type Account struct {
	Name       string
	Login      string
	Password   string
	Status     string
	Created    string
	Token      string
	Routes     string
	FieldCount int
}

func ParseAccount(row string) Account {
	fields := strings.Split(row, ":")
	account := Account{FieldCount: len(fields)}
	if len(fields) >= 3 {
		account.Name, account.Login, account.Password = fields[0], fields[1], fields[2]
	}
	if len(fields) >= 4 {
		account.Status = fields[3]
	}
	if len(fields) >= 5 {
		account.Created = fields[4]
	}
	if len(fields) >= 6 {
		account.Token = fields[5]
	}
	if len(fields) == 7 {
		account.Routes = fields[6]
	}
	return account
}

func (a Account) Enabled() bool { return a.Status != "disabled" }

// Allows applies explicit grants first, then the route's default membership.
func (a Account) Allows(route Route) bool {
	member := route.ExitID == "" || route.ExitID == "local" || Member(route.Members, a.Login)
	return a.AllowsGrant(route.ID, member)
}

func Member(scope, login string) bool {
	return scope == "*" || strings.Contains(","+scope+",", ","+login+",")
}

func (a Account) AllowsGrant(id string, member bool) bool {
	if a.Routes == "" {
		return member
	}
	return strings.Contains(","+a.Routes+",", ","+id+",")
}

func (a Account) Row() string {
	values := []string{a.Name, a.Login, a.Password, a.Status, a.Created, a.Token, a.Routes}
	return strings.Join(values[:a.FieldCount], ":")
}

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
