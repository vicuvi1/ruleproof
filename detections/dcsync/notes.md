# attack

Domain controllers copy password data to each other. This is called replication. In a DCSync attack, a normal
computer pretends to be a domain controller and asks for this data. The attacker needs an account with the
replication rights, for example a domain administrator. Mimikatz can then read the hash of any user, including
`krbtgt`, without logging on to a domain controller.

# logs

The domain controller writes event 4662 when someone uses a right on a directory object. The rights are stored as
GUIDs. `1131f6aa…` is *Replicating Directory Changes* and `1131f6ad…` is *Replicating Directory Changes All*, the
one that includes passwords. Who asked is in `SubjectUserName`.

# tuning

The first version matched every use of these rights. The attack recordings also contain normal replication by
`DC1$`, so it fired on a domain controller doing its job. I exclude accounts that end with `$`, because these
are computer accounts.

**I could not measure false positives.** The clean logs contain no event 4662 at all, so "0 false
positives" would be an empty number. In a real domain I would expect alerts from directory synchronisation products.

# evasion

- Use the account of a computer. Its name ends with `$`, so the exclusion hides it. A better exclusion is a
  list of the real domain controllers, but that list is different in every company.
- Add a false domain controller (DCShadow) or copy the database file `ntds.dit` instead.
- Nothing is logged at all if auditing of *Directory Service Access* is off.

# triage

1. Look at `SubjectUserName`. Is it the service account of a known synchronisation product?
2. Find the logon with the same `SubjectLogonId` (event 4624) on the domain controller. It shows the source IP address.
3. Is that address a domain controller or the synchronisation server? If not, this is very likely an attack.
4. Do not wait for more proof. Escalate at once: the attacker may have every password hash of the domain.
5. Tier 2 or incident response decides about disabling the account and resetting `krbtgt` twice.
