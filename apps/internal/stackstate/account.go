package stackstate

import (
	"strings"
)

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
