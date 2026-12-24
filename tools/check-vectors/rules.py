"""Who has which role, and what follows from it, worked out from a set of changes.

Written from "What counts", "Roots" and "Changing people and roots" of the specification, as sets and as plainly as
the text says it. It is slow on purpose: nothing here is remembered from one step to the next, so there is nothing
to go wrong in that.

  here    signed by the Owner, or knows a change of the Owner, itself here, that gives the signer role 3
  Admin   role 3 in every change of the Owner in force about them, and in at least one
  counts  the Owner's changes; any other if made in office: each lowering of its signer either knows it, or is answered,
          also by way of other changes of the Owner about the signer, by a change of the Owner with role 3 for the
          signer that it knows
  role    3 for an Admin; else the lowest role in force, 3 taken as 2; else 0
  file    counts if its signer has role 2 or more, or if every change in force that gives them less lists it
  kept    what counts, and what is here and named by something that counts
  knew more    who made a change that names one that is not here, whether anybody misses that one or not
  unheard    what somebody decided about others in changes that do not count, as far as nobody has answered it and it
             would make a difference
"""

from collections import namedtuple

Entry = namedtuple("Entry", "role files mark")
# `people`: Entry by person. `to`: who has a wrapping. `broken_for`: whose wrapping does not open. `sealed_opens`:
# whether the older roots do.
Change = namedtuple("Change", "id signer people known older to broken_for sealed_opens")
File = namedtuple("File", "id signer root")


def knows(change):
    return change.known | change.older


def in_force(changes, person):
    about = [c for c in changes if person in c.people]
    answered = set().union(*map(knows, about))
    return [c for c in about if c.id not in answered]


def lowest(changes, person):
    """Rule 4 for those in force: 3 is taken as 2, and without one it is nobody"""
    return min((min(c.people[person].role, 2) for c in changes), default=0)


def always(changes, person, holds):
    """Whether something holds in each of these changes, and there is one"""
    return bool(changes) and all(holds(c.people[person]) for c in changes)


class State:
    def __init__(self, owner, changes, files):
        """`changes` are well-formed and their signatures are good."""
        self.owner, self.files_here = owner, files
        own = [c for c in changes if c.signer == owner]
        people = {p for c in own for p in c.people}
        raised = {p: {c.id for c in own if p in c.people and c.people[p].role == 3} for p in people}
        here = [c for c in changes if c.signer == owner or knows(c) & raised.get(c.signer, set())]
        if not any(owner in c.people for c in own):
            here = own = []
        self.here = {c.id: c for c in here}
        self.people = {p for c in here for p in c.people} - {owner}
        self.own = own

        self.admins = {p for p in self.people if always(in_force(own, p), p, lambda e: e.role == 3)}
        self.marked = {p for p in self.people if always(in_force(own, p), p, lambda e: e.mark == 1)}
        self.lowerings = {
            p: {c.id for c in own if p in c.people and c.people[p].role < 3} for p in self.people if raised.get(p)
        }
        former = {p for p, lowerings in self.lowerings.items() if lowerings} - self.admins

        self.counts = {c.id: c for c in here if c.signer == owner or self.in_office(c)}
        self.force = {p: in_force(self.counts.values(), p) for p in self.people}
        self.roles = {owner: 4} if here else {}
        for p in self.people:
            role = 3 if p in self.admins else lowest(self.force[p], p)
            if role:
                self.roles[p] = role
        self.members = set(self.roles)

        self.files = {f.id: f for f in files if self.accepts(f)}
        named = {f.root for f in self.files.values()}.union(*map(knows, self.counts.values()))
        self.kept = set(self.counts) | named & set(self.here)
        # R2: what a file that counts names, or a change that counts and is not by a former Admin.
        self.missing = {}
        for kind, name, ids in [("files", f.id, {f.root}) for f in self.files.values()] + [
            ("changes", c.id, knows(c)) for c in self.counts.values() if c.signer not in former
        ]:
            for i in ids - set(self.here):
                self.missing.setdefault(i, {"changes": set(), "files": set()})[kind].add(name)
        self.knew_more = {i for i, c in self.here.items() if knows(c) - set(self.here)}
        self.holders = self.who_has()
        self.holders_by_equals = self.who_has(left_out=self.knew_more)

    def in_office(self, change):
        signer = change.signer
        about = [c for c in self.own if signer in c.people]
        for lowering in self.lowerings.get(signer, ()):
            if change.id in knows(self.here[lowering]):
                continue
            answers, grown = set(), {lowering}
            while grown:
                grown = {c.id for c in about if knows(c) & grown} - answers
                answers |= grown
            if not any(c.id in answers & knows(change) and c.people[signer].role == 3 for c in about):
                return False
        return True

    def accepts(self, file):
        if self.roles.get(file.signer, 0) >= 2:
            return True
        lists = [c.people[file.signer].files for c in self.force.get(file.signer, ()) if c.people[file.signer].role < 2]
        return bool(lists) and all(file.id in files for files in lists)

    def who_has(self, left_out=frozenset()):
        """Who has the root of a change, as far as others can tell. The `older` of what is left out do not matter."""
        has = {i: {c.signer, *c.to} for i, c in self.here.items()}
        through = [(i, c.older & set(self.here)) for i, c in self.counts.items() if i not in left_out]
        while True:
            more = [(o, i) for i, older in through for o in older if not has[i] <= has[o]]
            if not more:
                return has
            for older, i in more:
                has[older] |= has[i]

    def opens(self, person):
        """Whose roots a device of this person can open. Only kept changes are used.

        Whoever made a change needs a wrapping like everybody else."""
        out, grown = set(), {i for i in self.kept if person in self.here[i].to - self.here[i].broken_for}
        while grown:
            out |= grown
            grown = {
                o for i in grown & self.kept if self.here[i].sealed_opens for o in self.here[i].older & set(self.here)
            } - out
        return out

    def root_to_write(self, person):
        """R1: of a change that counts, exactly the members have it, and it is or knows every lowering and every change
        that counts and gives role 0.

        Whoever knew more has decided who has the root, and may have handed on others too. Of several the one that
        knows most, then the one with the smallest hash."""
        removals = {i for i, c in self.counts.items() if any(e.role == 0 for e in c.people.values())}
        to_know, opens = removals.union(*self.lowerings.values()), self.opens(person)
        fit = [
            c
            for i, c in self.counts.items()
            if i in opens
            and (i in self.knew_more or self.holders_by_equals[i] <= self.members <= self.holders[i])
            and to_know <= knows(c) | {i}
        ]
        return min(fit, key=lambda c: (-len(knows(c) & set(self.here)), c.id)).id if fit else None

    def makes_a_root(self, person):
        """R4: an Admin or the Owner, if R1 finds none, or if a member lacks a root that this device can open.

        That of somebody who knew more is no reason."""
        lacks = any(not self.members <= self.holders[i] for i in self.opens(person) & self.kept - self.knew_more)
        return self.roles.get(person, 0) >= 3 and (self.root_to_write(person) is None or lacks)

    def next_change(self, person):
        """R3: what the next change by this person has in `known` and in `older`"""
        older = self.opens(person) & self.kept - self.knew_more
        return {"who": person, "known": sorted(self.kept - older), "older": sorted(older)}

    def next_changes(self):
        return [self.next_change(p) for p, role in sorted(self.roles.items()) if role >= 3]

    def files_to_list(self, person, taken_back=frozenset()):
        """What goes into `files` if this person gets a role below 2 now, as if what the same change takes back had
        never counted.

        Of an Editor or an Admin it is what is here. Of anybody else a file counts only if it is in every list in
        force, and these also keep what is not here."""
        force = in_force([c for i, c in self.counts.items() if i not in taken_back], person)
        if person in self.admins or lowest(force, person) >= 2:
            return {f.id for f in self.files_here if f.signer == person and f.root in self.here}
        lists = [c.people[person].files for c in force if c.people[person].role < 2]
        return set(frozenset.intersection(*lists)) if lists else set()

    def next_files(self):
        everybody = {f.signer for f in self.files_here}.union(*(c.people for c in self.here.values())) - {self.owner}
        return [{"who": p, "files": sorted(self.files_to_list(p))} for p in sorted(everybody)]

    def next_files_without(self):
        """The same if the change takes back all that somebody did, for those about whom that says something"""
        out = []
        for by in sorted({c.signer for c in self.counts.values()} - {self.owner}):
            theirs = {i: c for i, c in self.counts.items() if c.signer == by}
            for p in sorted({p for c in theirs.values() for p in c.people}):
                out.append({"by": by, "who": p, "files": sorted(self.files_to_list(p, theirs.keys()))})
        return out

    def unheard(self):
        """What people are asked about: what has no effect because a lowering did not know it.

        If everything by B counted, their words about somebody that nobody has answered would be in force. Those of
        them that do not count now are the last ones. The lowest role of these is what B wanted."""
        out = []
        for b in sorted({c.signer for i, c in self.here.items() if i not in self.counts}):
            all_heard = [c for i, c in self.here.items() if i in self.counts or c.signer == b]
            for person in sorted({p for c in all_heard for p in c.people} - self.admins - {self.owner, b}):
                in_force_then = in_force(all_heard, person)
                last = [c for c in in_force_then if c.id not in self.counts]
                now = self.roles.get(person, 0)
                if not last or lowest(in_force_then, person) == now:
                    continue
                wanted = lowest(last, person)
                asked = {"by": b, "who": person, "role": wanted, "now": now, "changes": sorted(c.id for c in last)}
                if wanted < now:
                    # What a change would list now, as far as every list of the last words has it too.
                    lists = [c.people[person].files for c in last if c.people[person].role < 2]
                    asked["files"] = sorted(self.files_to_list(person).intersection(*lists))
                out.append(asked)
        return out

    def result(self):
        """In the form of the vectors, everything sorted"""
        people = []
        everybody = {f.signer for f in self.files_here}.union(
            *({c.signer, *c.people, *c.to} for c in self.here.values())
        )
        for p in sorted(everybody):
            about = {"who": p, "role": self.roles.get(p, 0), "opens": sorted(self.opens(p))}
            if p in self.members:
                about |= {"root_to_write": self.root_to_write(p), "makes_a_root": self.makes_a_root(p)}
            people.append(about)
        return {
            "here": sorted(self.here),
            "counts": sorted(self.counts),
            "files": sorted(self.files),
            "kept": sorted(self.kept),
            "marked": sorted(self.marked),
            "missing": [
                {"change": i, **{k: sorted(v) for k, v in by.items()}} for i, by in sorted(self.missing.items())
            ],
            "holders": [{"change": i, "who": sorted(who)} for i, who in sorted(self.holders.items())],
            "people": people,
            "unheard": self.unheard(),
        }
