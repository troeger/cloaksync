# Terms

| Term | Meaning |
|---|---|
| Account console | The page where users log in and edit their own details. The user profile decides which fields it shows. |
| User profile | The config for the whole realm that defines which attributes users have and who can see or edit them. |
| Attribute group | A section with a heading on the account console page. It has nothing to do with user groups. |
| User group | A group that keycloak users are members of, like k8s-users. It decides who gets a namespace. |
| Realm role | A Keycloak role, like k8s-user. Members of groups with this role get a namespace. |
| Realm | A separate space in Keycloak with its own users, groups, roles and settings. CloakSync works in one realm. |

