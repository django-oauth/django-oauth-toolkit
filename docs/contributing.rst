============
Contributing
============

By contributing you agree to abide by the `Code of Conduct <https://github.com/django-oauth/django-oauth-toolkit/blob/master/CODE_OF_CONDUCT.md>`_ and follow the `guidelines <https://django-oauth-toolkit.readthedocs.io/en/latest/contributing.html>`_.


Setup
=====

Fork ``django-oauth-toolkit`` repository on `GitHub <https://github.com/django-oauth/django-oauth-toolkit>`_ and follow these steps:

 * Create a virtualenv and activate it
 * Clone your repository locally

Issues
======

You can find the list of bugs, enhancements and feature requests on the
`issue tracker <https://github.com/django-oauth/django-oauth-toolkit/issues>`_. If you want to fix an issue, pick up one and
add a comment stating you're working on it.

Code Style
==========

The project uses `ruff <https://docs.astral.sh/ruff/>`_ for linting, formatting the code and sorting imports,
and `pre-commit <https://pre-commit.com/>`_ for checking/fixing commits for correctness before they are made.

You will need to install ``pre-commit`` yourself, and then ``pre-commit`` will
take care of installing ``ruff``.

After cloning your repository, go into it and run::

    pre-commit install

to install the hooks. On the next commit that you make, ``pre-commit`` will
download and install the necessary hooks (a one off task). If anything in the
commit would fail the hooks, the commit will be abandoned. For ``ruff``, any
necessary changes will be made automatically, but not staged.
Review the changes, and then re-stage and commit again.

Using ``pre-commit`` ensures that code that would fail in QA does not make it
into a commit in the first place, and will save you time in the long run. You
can also (largely) stop worrying about code style, although you should always
check how the code looks after ``ruff`` has formatted it, and think if there
is a better way to structure the code so that it is more readable.

Type annotations
================

The codebase is being typed incrementally rather than in a single sweep. When
you change a function or method signature, add type annotations to it (both the
parameters and the return type). Please do not submit standalone typing-only
changes to code you are not otherwise touching — annotations should ride along
with the change that touches the signature.

Do not add a ``py.typed`` marker as part of this incremental work. Per
:pep:`561`, that marker tells downstream type checkers to use the package's
inline annotations; adding it while coverage is still sparse would expose
incomplete — and therefore potentially misleading — type information to users.
Whether and when the project ships one is a separate decision that has not been
made.

Documentation
=============

You can edit the documentation by editing files in :file:`docs/`. This project
uses sphinx to turn ``ReStructuredText`` into the HTML docs you are reading.

To install the documentation dependencies directly (outside of tox)::

    pip install .[docs]
    # or with uv:
    uv sync --extra docs

In order to build the docs in to HTML, you can run::

    tox -e docs

This will build the docs, and place the result in :file:`docs/_build/html`.
Alternatively, you can run::

    tox -e livedocs

This will run ``sphinx`` in a live reload mode, so any changes that you make to
the ``RST`` files will be automatically detected and the HTML files rebuilt.
It will also run a simple HTTP server available at `<http://localhost:8000/>`_
serving the HTML files, and auto-reload the page when changes are made.

This allows you to edit the docs and see your changes instantly reflected in
the browser.

* `ReStructuredText primer
  <https://www.sphinx-doc.org/en/master/usage/restructuredtext/basics.html>`_

Translations
============

You can contribute international language translations using
`django-admin makemessages <https://docs.djangoproject.com/en/dev/ref/django-admin/#makemessages>`_.

For example, to add Deutsch::

    cd oauth2_provider
    django-admin makemessages --locale de

Then edit :file:`locale/de/LC_MESSAGES/django.po` to add your translations.

When deploying your app, don't forget to compile the messages with::

    django-admin compilemessages


Migrations
==========

If you alter any models, a new migration will need to be generated. This step is frequently missed
by new contributors. You can check if a new migration is needed with::

  tox -e migrations-dj52-lite3

And, if a new migration is needed, use::

    django-admin makemigrations --settings tests.settings

Auto migrations frequently have ugly names like ``0004_auto_20200902_2022``. You can make your migration
name "better" by adding the ``-n name`` option::

    django-admin makemigrations --settings tests.settings -n widget

The ``tests`` app defines concrete models on top of every abstract model in ``oauth2_provider``
(``BaseTestApplication``, ``SampleRefreshToken``, the OIDC ``LocalIDToken``, and so on), so altering
an abstract model produces migrations in **two** places::

    Migrations for 'oauth2_provider':
      oauth2_provider/migrations/0026_widget.py
    Migrations for 'tests':
      tests/migrations/0022_widget.py

Commit both. Running ``makemigrations`` under a settings module that installs ``oauth2_provider``
alone writes only the first one and leaves ``tests/migrations`` stale, which
``tox -e scenario-migrate-swapped-dj52-lite3`` then fails on.


Swappable models
----------------

Most of this project's models are swappable (``OAUTH2_PROVIDER_APPLICATION_MODEL``,
``OAUTH2_PROVIDER_REFRESH_TOKEN_MODEL`` and friends), and ``makemigrations`` does not generate the
dependency that swapping needs. Add it by hand to any migration that touches a swappable model, so
the swapped-in model's app is migrated first::

    from oauth2_provider.settings import oauth2_settings

    class Migration(migrations.Migration):
        dependencies = [
            ("oauth2_provider", "0021_translatable_field_labels"),
            migrations.swappable_dependency(oauth2_settings.REFRESH_TOKEN_MODEL),
        ]

Schema operations need nothing further: Django skips them automatically when the model is swapped
out, because ``Options.can_migrate()`` is false for a swapped model.

Data migrations do need more. ``swappable_dependency()`` resolves to ``(app_label, "__first__")``, so
it only orders this migration after the swapped-in model's *initial* migration -- not after whichever
migration of that app adds the field you are about to write to. A ``RunPython`` that backfills a new
field therefore has to bail out when the model is swapped out, and the swapping project backfills in
its own migration instead (note this in ``CHANGELOG.md`` so deployments know to write one)::

    def forwards(apps, schema_editor):
        RefreshToken = apps.get_model(oauth2_settings.REFRESH_TOKEN_MODEL)
        if RefreshToken._meta.label_lower != "oauth2_provider.refreshtoken":
            # Swapped out: this migration's schema operations were skipped, so the
            # column does not exist here. The swapped app backfills it itself.
            return
        ...

``oauth2_provider/migrations/0019_application_registration_source.py`` is the worked example.


Testing data migrations
-----------------------

When testing a data migration, make sure to create test data using the
historical model state from the migration immediately before the one you
want to test. It is encouraged to use the ``Historical*`` models for this.
Drive the migrations through ``MigrationExecutor`` rather than the ``migrate``
management command, which keeps the example consistent with this project's own
migration tests (see ``tests/test_migration_0012_hang.py``). For example, to
test a data migration that runs after ``0011_refreshtoken_token_family``:

.. code-block:: python

    from django.db import connection
    from django.db.migrations.executor import MigrationExecutor

    app_label = "oauth2_provider"
    before = (app_label, "0011_refreshtoken_token_family")
    target = (app_label, "0012_add_token_checksum")

    # Move the schema to the state right before the migration under test.
    executor = MigrationExecutor(connection)
    executor.migrate([before])

    # Build the historical model state from the "before" migration and use the
    # ``Historical*`` models to create test data.
    executor = MigrationExecutor(connection)
    state = executor.loader.project_state(before)
    HistoricalApplication = state.apps.get_model(app_label, "Application")
    HistoricalAccessToken = state.apps.get_model(app_label, "AccessToken")

    app = HistoricalApplication.objects.create(
        name="Test App",
        client_type="confidential",
        authorization_grant_type="password",
    )

    HistoricalAccessToken.objects.create(
        token="dummy-token",
        application=app,
        expires="2030-01-01T00:00:00Z",
        scope="read write",
    )

    # Apply the migration under test through the same executor API. Rebuild the
    # executor first so its loader re-reads which migrations are recorded as
    # applied after the first migrate() call.
    executor = MigrationExecutor(connection)
    executor.migrate([target])

.. note::

    Because the example applies real migrations, it must run outside the implicit
    transaction that ``TestCase`` (and pytest's ``db`` fixture) wraps around each
    test; otherwise the schema changes can fail or be rolled back unexpectedly.
    Run it from a ``TransactionTestCase`` (or with pytest's ``transactional_db``
    fixture), as ``tests/test_migration_0012_hang.py`` does.

If you would rather not hand-roll this boilerplate, the
`django-test-migrations <https://github.com/wemake-services/django-test-migrations>`_
package wraps the same recipe (apply the previous migration, set up the data,
apply the migration under test, then assert) and additionally covers rollbacks
and migration-order/missing-migration checks.

.. note::

    For local debugging, you may want to inspect the SQL generated by a data
    migration (for example with ``shell_plus --print-sql`` from
    ``django-extensions``). Migration tests and pull requests should not depend
    on such tooling.

.. note::

    Writing safe migrations is a separate concern from testing them. When adding
    migrations, aim to make them safe for zero-downtime deployments whenever
    possible: avoid long-running data updates, full-table rewrites, and
    lock-heavy queries, as these can block application reads or writes during
    deployment and may cause downtime on large installations. This is hard to
    assert in a unit test, but
    `django-migration-linter <https://github.com/3YOURMIND/django-migration-linter>`_
    can flag backward-incompatible and lock-heavy operations in CI.


Pull requests
=============

Please avoid providing a pull request from your ``master`` and use **topic branches** instead; you can add as many commits
as you want but please keep them in one branch which aims to solve one single issue. Then submit your pull request. To
create a topic branch, simply do::

    git checkout -b fix-that-issue
    Switched to a new branch 'fix-that-issue'

When you're ready to submit your pull request, first push the topic branch to your GitHub repo::

    git push origin fix-that-issue

Now you can go to your repository dashboard on GitHub and open a pull request starting from your topic branch. You can
apply your pull request to the ``master`` branch of django-oauth-toolkit (this should be the default behaviour of GitHub
user interface).

When you begin your PR, you'll be asked to provide the following:

* Identify the issue number that this PR fixes (if any).
  That issue will automatically be closed when your PR is accepted and merged.

* Provide a high-level description of the change. A reviewer should be able to tell what your PR does without having
  to read the commit(s).

* Make sure the PR only contains one change. Try to keep the PR as small and focused as you can. You can always
  submit additional PRs.

* Any new or changed code requires that a unit test be added or updated. Make sure your tests check for
  correct error behavior as well as normal expected behavior. Strive for 100% code coverage of any new
  code you contribute! Improving unit tests is always a welcome contribution.
  If your change reduces coverage, you'll be warned by `Codecov <https://codecov.io/>`_.
  Use ``tests.utils.post_form`` to POST to OAuth endpoints in tests.

* Update the documentation (in `docs/`) to describe the new or changed functionality.

* Update ``CHANGELOG.md`` (only for user relevant changes). We use `Keep A Changelog <https://keepachangelog.com/en/1.0.0/>`_
  format which categorizes the changes as:

  * ``Added`` for new features.

  * ``Changed`` for changes in existing functionality.

  * ``Deprecated`` for soon-to-be removed features.

  * ``Removed`` for now removed features.

  * ``Fixed`` for any bug fixes.

  * ``Security`` in case of vulnerabilities. Follow the repository
    `security policy
    <https://github.com/django-oauth/django-oauth-toolkit/security/policy>`_
    and use GitHub private vulnerability reporting. Do not file a public issue
    or submit a public PR until directed to do so.

* Make sure your name is in :file:`AUTHORS`. We want to give credit to all contributors!

If your PR is not yet ready to be merged mark it as a Work-in-Progress
By prepending ``WIP:`` to the PR title so that it doesn't get inadvertently approved and merged.

Make sure to request a review by assigning Reviewer ``django-oauth/django-oauth-toolkit``.
This will assign the review to the project team and a member will review it. In the meantime you can continue to add
commits to your topic branch (and push them up to GitHub) either if you see something that needs changing, or in
response to a reviewer's comments.  If a reviewer asks for changes, you do not need to close the pull and reissue it
after making changes. Just make the changes locally, push them to GitHub, then add a comment to the discussion section
of the pull request.

Using LLM tools
===============

You are strongly encouraged to use LLM tools to provide initial feedback on your PRs before requesting a review from a maintainer.
This can help you catch and fix issues early, and make the review process smoother for everyone involved.

As maintainers, we will also use LLM tools to provide feedback on PRs as well. Treat the LLM feedback as you would feedback from
a human reviewer, and respond to it in the same way. In particular, when you receive LLM feedback on your PR, you should verify
the feedback against the relevant specs, tests, best practices, and the actual behavior of the codebase. If the feedback is valid,
address the issue and push the changes. If the feedback is not valid, you can push back with a short rationale explaining why you
disagree with the suggestion.


Rebase pull request branches regularly
======================================

It's a good practice to rebase your pull request branches regularly. To do this, first fetch the latest changes from the upstream
repository, then rebase your branch on top of the latest master. This helps to keep your branch up to date with the latest changes
and reduces the chances of merge conflicts when you submit your pull request.

To fetch upstream changes::

    git remote add upstream https://github.com/django-oauth/django-oauth-toolkit.git
    git fetch upstream

Then rebase your branch on top of the latest master::

    git rebase --autostash upstream/master

For more information, see the `GitHub Docs on forking the repository <https://docs.github.com/en/pull-requests/collaborating-with-pull-requests/working-with-forks/fork-a-repo>`_.

.. note:: we use rebasing, so your pull requests can be fast-forwarded: we avoid *merge commits* in feature branches.

How to get your pull request accepted
=====================================

We really want your code, so please follow these simple guidelines to make the process as smooth as possible.

The Checklist
-------------

A checklist template is automatically added to your PR when you create it. Make sure you've done all the
applicable steps and check them off to indicate you have done so. This is
what you'll see when creating your PR::

  Fixes #

  ## Description of the Change

  ## Checklist

  - [ ] PR only contains one change (considered splitting up PR)
  - [ ] unit-test added
  - [ ] documentation updated
  - [ ] `CHANGELOG.md` updated (only for user relevant changes)
  - [ ] author name in `AUTHORS`

Any PRs that are missing checklist items will not be merged and may be reverted if they are merged by
mistake.


Run the tests!
--------------

Django OAuth Toolkit aims to support different Python and Django versions, so we use **tox** to run tests on multiple
configurations. At any time during the development and at least before submitting the pull request, please run the
testsuite via::

    tox

The first thing the core committers will do is run this command. Any pull request that fails this test suite will be
**immediately rejected**.

A passing tox env only shows that the suite passes on the versions the env actually installed, which are not always the
ones in its name. tox installs an env's ``deps`` (the Django pin) first and the ``test`` extra afterwards. Without
constraints, pip replaces the pinned Django when a test dependency needs a newer one, and the env still passes: for a
while every Django 4.2, 5.0 and 5.1 env ran Django 5.2 or 6.1 this way (#1944). ``constrain_package_deps`` and
``use_frozen_constraints`` in ``[testenv]`` now prevent that, so keep them. When you add or change an env, its
``deps`` or ``extras``, or a dependency's version bounds, still check what each affected env really runs::

    tox -e py312-dj52-lite3 --notest --list-dependencies
    .tox/py312-dj52-lite3/bin/python -c "import django; print(django.get_version())"

``--list-dependencies`` makes tox print the env's installed packages as one comma-separated line. CI turns it on, so in
a CI job's log that line comes just before the env's ``commands[0]>`` line.

In version-gated code and tests, compare ``django.VERSION`` against a two-component tuple, as in
``django.VERSION >= (5, 1)``. Never compare the major and minor numbers separately:
``VERSION[0] >= 5 and VERSION[1] >= 1`` is false on Django 6.0. Never compare three or more components either: on
Django main, ``django.VERSION >= (6, 1, 3)`` emits ``RemovedInDjango2028Warning``, because ``django.VERSION`` becomes
``(year, patch, status, iteration)`` from 2028. Remove a version gate once the minimum supported Django makes it always
true or always false.

Standalone backend DB checks
----------------------------

In addition to the default SQLite test flow, we run backend-specific standalone database checks for PostgreSQL, MySQL
and Oracle. To keep CI runtime and resource usage bounded, backend DB checks cover the latest Django release in each
supported major line: 5.2 and 6.1.

Backend env names follow ``py{python}-dj{django}-{db}``, and migration env names mirror that
with ``migrations-dj{django}-{db}``. For example, ``py312-dj52-pg16`` and
``migrations-dj52-pg16``. This naming is intentional: it keeps DB engine/version explicit and
ready for topology variants like ``-pr``.

Run PostgreSQL standalone checks locally::

  docker compose -f docker-compose.postgres.yml up -d --wait
  tox -e py312-dj52-pg16
  tox -e migrations-dj52-pg16
  tox -e py314-dj61-pg16
  tox -e migrations-dj61-pg16
  docker compose -f docker-compose.postgres.yml down -v

Run PostgreSQL primary/replica topology checks locally::

  docker compose -f docker-compose.postgres-pr.yml up -d --wait
  docker compose -f docker-compose.postgres-pr.yml exec -T postgres-replica psql -U dot -d dot -tAc "SELECT pg_is_in_recovery()"
  tox -e py312-dj52-pg16-pr
  tox -e migrations-dj52-pg16-pr
  tox -e py314-dj61-pg16-pr
  tox -e migrations-dj61-pg16-pr
  docker compose -f docker-compose.postgres-pr.yml down -v

Run MySQL standalone checks locally::

  docker compose -f docker-compose.mysql.yml up -d --wait
  tox -e py312-dj52-my84
  tox -e migrations-dj52-my84
  tox -e py314-dj61-my84
  tox -e migrations-dj61-my84
  docker compose -f docker-compose.mysql.yml down -v

Run MySQL primary/replica topology checks locally::

  docker compose -f docker-compose.mysql-pr.yml up -d --wait
  docker compose -f docker-compose.mysql-pr.yml exec -T mysql-primary mysql -udot -pdot -e "SELECT @@server_id"
  docker compose -f docker-compose.mysql-pr.yml exec -T mysql-replica mysql -udot -pdot -e "SELECT @@server_id"
  tox -e py312-dj52-my84-pr
  tox -e migrations-dj52-my84-pr
  tox -e py314-dj61-my84-pr
  tox -e migrations-dj61-my84-pr
  docker compose -f docker-compose.mysql-pr.yml down -v

Run Oracle standalone checks locally::

  docker compose -f docker-compose.oracle.yml up -d --wait
  tox -e py312-dj52-ora23
  tox -e migrations-dj52-ora23
  tox -e py314-dj61-ora23
  tox -e migrations-dj61-ora23
  docker compose -f docker-compose.oracle.yml down -v

A few things differ for Oracle. The container is ``gvenzl/oracle-free`` and takes a few minutes to become healthy on
its first start. The suite connects as ``SYSTEM`` (see :file:`tests/oracle_settings.py`) because Django's Oracle test
runner creates and drops its own test user and tablespaces, which needs privileges the image's application user does
not have; that is also why there is no ``docker/oracle-init`` directory. The Oracle environments run the suite
single-process: pytest-xdist gives each worker its own ``TEST['NAME']``, but Oracle derives the test schema from
``TEST['USER']``, which the workers would share.

OpenID Foundation conformance suite
-----------------------------------

``tests/openid-conformance-suite`` runs the official `OpenID Conformance Suite
<https://openid.net/certification/about-conformance-suite/>`_, the test modules used for OpenID
Provider certification, against the ``tests/app/idp`` demo provider inside Docker: every
certification plan whose profile the toolkit implements (Config, Basic, Implicit, Hybrid, Dynamic
and RP-Initiated Logout, with static and dynamically registered clients). CI runs it as the
``openid-conformance-suite`` job, one matrix entry per plan. Locally (Docker required)::

  tox -e openid-conformance-suite                  # every plan
  tox -e openid-conformance-suite -- --plan basic  # one plan; --list-plans shows them

Accepted deviations are recorded per plan under ``tests/openid-conformance-suite/expected/``;
any other failure or warning fails the run. The toolkit's known gaps are recorded there as a
baseline, so every plan is required for a merge and a new failure or warning in any of them fails
CI. A change that fixes a gap makes CI fail too until its baseline entries are removed: regenerate
them with ``tests/openid-conformance-suite/baseline.py`` from the job's ``runner.log`` and commit
the diff with the fix. The one plan that cannot complete yet (RP-Initiated Logout with dynamically
registered clients) is marked ``optional`` in the workflow and only reports its results.
``tests/openid-conformance-suite/README.md`` describes the plans, how to run a single one, and how
to update the waivers or the pinned suite version. It also explains the one Dynamic plan condition
CI waives because it cannot satisfy it, the manual signing-key rotation that passes it, and how the
stack lets the IdP fetch the suite's ``jwks_uri``.
These runs are not a certification: that still means running the hosted suite at
certification.openid.net and submitting the results.

Add the tests!
--------------

Whenever you add code, you have to add tests as well. We cannot accept untested code, so unless it is a peculiar
situation you previously discussed with the core committers, if your pull request reduces the test coverage it will be
**immediately rejected**.

You can check your coverage locally with the `coverage <https://pypi.org/project/coverage/>`_ package after running tox::

  pip install coverage
  coverage html -d mycoverage

Open :file:`mycoverage/index.html` in your browser and you can see a coverage summary and coverage details for each file.

There's no need to wait for Codecov to complain after you submit your PR.

The tests are generic and written to work with both single database and multiple database configurations. tox will run
tests both ways. You can see the configurations used in tests/settings.py and tests/multi_db_settings.py.

When there are multiple databases defined, Django tests will not work unless they are told which database(s) to work with.
For test writers this means any test must either:

- instead of Django's TestCase or TransactionTestCase use the versions of those
  classes defined in tests/common_testing.py
- when using pytest's `django_db` mark, define it like this:
  `@pytest.mark.django_db(databases="__all__")`

In test code, anywhere the database is referenced the Django router needs to be used exactly like the package's code:

.. code-block:: python

    token_database = router.db_for_write(AccessToken)
    with self.assertNumQueries(1, using=token_database):
        # call something using the database

Without the 'using' option, this test fails in the multiple database scenario because 'default' will be used instead.

Debugging the Tests Interactively
---------------------------------

Interactive Debugging allows you to set breakpoints and inspect the state of the program at runtime. We strongly
recommend using an interactive debugger to streamline your development process.

VS Code
^^^^^^^

VS Code is a popular IDE that supports debugging Python code. You can debug the tests interactively in VS Code by
following these steps:

.. code-block:: bash

    pip install .[test]
    # open the project in VS Code
    # click Testing (erlenmeyer flask) on the Activity Bar
    # select the test you want to run or debug



Code conventions matter
-----------------------

There are no good nor bad conventions, just follow PEP8 (run some lint tool for this) and nobody will argue.
Try reading our code and grasp the overall philosophy regarding method and variable names, avoid *black magics* for
the sake of readability, keep in mind that *simple is better than complex*. If you feel the code is not straightforward,
add a comment. If you think a function is not trivial, add a docstrings.

To see if your code formatting will pass muster use::

  tox -e lint

The contents of this page are heavily based on the docs from `django-admin2 <https://github.com/twoscoops/django-admin2>`_

Maintainer Checklist
====================
The following notes are to remind the project maintainers and leads of the steps required to
review and merge PRs and to publish a new release.

Security Vulnerabilities and Releases
-------------------------------------

Vulnerability reports and releases containing security fixes follow the public
:doc:`security vulnerability response and release process <security_process>`.
That runbook covers advisory collaboration, private maintainer integration,
full-stack validation, public promotion, package publication, disclosure, and
failure handling. It supersedes the ordinary public PR workflow until the
coordinated disclosure begins.

Reviewing and Merging PRs
-------------------------

- Make sure the PR description includes the `pull request template
  <https://github.com/django-oauth/django-oauth-toolkit/blob/master/.github/pull_request_template.md>`_
- Confirm that all required checklist items from the PR template are both indicated as done in the
  PR description and are actually done.
- Perform a careful review and ask for any needed changes.
- Make sure any PRs only ever improve code coverage percentage.
- All PRs should be be reviewed by one individual (not the submitter) and merged by another.

PRs that are incorrectly merged may (reluctantly) be reverted by the Project Leads.

Maintenance Branches and Backports
----------------------------------

Releases are normally cut from ``master``. When a fix has to reach users before the next minor
release is ready, it is released from a maintenance branch instead.

Which release lines receive fixes
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

- Only the latest published minor release line receives patch releases, and only while the next
  minor release is being developed on ``master``. For example, while 3.5 is in development, fixes
  are backported to 3.4 and released as 3.4.x; once 3.5.0 is published, the 3.4 line stops
  receiving patch releases.
- A fix qualifies for a backport when it fixes a security issue, a crash (such as an HTTP 500),
  data loss or corruption, or breakage caused by a new release of a dependency the release line
  supports.
- A backport must not change documented behavior, add settings or models, or add a migration,
  unless a security fix cannot be made without one. Prefer the narrowest change that fixes the
  bug, even when ``master`` fixed it as part of a larger change.
- Older release lines receive security fixes only, case by case, as described in the
  `security policy <https://github.com/django-oauth/django-oauth-toolkit/blob/master/.github/SECURITY.md>`_.

Creating a maintenance branch
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

A maintenance branch is named after its release line with an ``.x`` suffix, such as ``3.4.x``. It
is created when the first backport is needed, from the point the maintainers choose, normally the
tag of the latest release in that line:

.. code-block:: bash

    git fetch origin --tags
    git switch -c 3.4.x 3.4.1
    git push -u origin 3.4.x

Maintenance branches are protected by the same repository ruleset as ``master``, so they take
changes only through reviewed pull requests with passing CI. Do not push to them directly.

Backporting a fix
^^^^^^^^^^^^^^^^^

- Land the fix on ``master`` first, unless the bug exists only on the maintenance branch.
- Open a separate pull request against the maintenance branch for each backported fix, from a
  branch created off that maintenance branch. Start its title with the release line, for example
  ``[3.4.x] fix(device): check device grant expiry when polling``, and link the ``master`` pull
  request it backports.
- Use ``git cherry-pick -x <commit>`` when the change applies cleanly, so the commit records its
  origin. When it does not (for example, because code moved after the release), port it by hand,
  keep the tests, and say in the pull request what differs from ``master`` and why.
- Add the entry to the ``## [unreleased]`` section of the maintenance branch's
  :file:`CHANGELOG.md`, describing the behavior of that release line.
- Release from the maintenance branch as described in `Publishing a Release`_, with the release
  PR targeting the maintenance branch and the tag created on it. Then add the patch release's
  CHANGELOG section to ``master`` as well, so ``master``'s CHANGELOG lists every published release.

End to End Testing
------------------

There is a demonstration Identity Provider (IDP) and Relying Party (RP) to allow for
end to end testing. They can be launched directly by following the instructions in
/test/apps/README.md or via docker compose. To launch via docker compose

.. code-block:: bash

    # build the images with the current code
    docker compose build
    # wipe any existing services and volumes
    docker compose rm -v
    # start the services
    docker compose up -d

Please verify the RP behaves as expected by logging in, reloading, and logging out.

open http://localhost:5173 in your browser and login with the following credentials:

username: superuser
password: password

Publishing a Release
--------------------

Only maintainers can publish a release to pypi.org
and rtfd.io. This checklist is a reminder of the required steps.

For a release containing an undisclosed security fix, first follow
:doc:`security_process`; the normal release steps below apply where they are not
superseded by its coordinated cutover procedure.

- When planning a new release, create a `milestone
  <https://github.com/django-oauth/django-oauth-toolkit/milestones>`_
  and assign issues, PRs, etc. to that milestone.
- Review all commits since the last release and confirm that they are properly
  documented in the CHANGELOG. Reword entries as appropriate with links to docs
  to make them meaningful to users.
- Make a final PR for the release that updates:

  - :file:`CHANGELOG.md` to show the release date.
  - :file:`oauth2_provider/__init__.py` to set ``__version__ = "..."``

- Once the final PR is merged, create and push a tag for the release. You'll shortly
  get a notification of the availability of two pypi packages (source tgz
  and wheel). Download these locally before releasing them.
- After the packages are published to pypi.org, the release workflow automatically
  creates a `GitHub release <https://github.com/django-oauth/django-oauth-toolkit/releases>`_
  for the tag, using that version's section of :file:`CHANGELOG.md` as the release
  notes. If the workflow fails because the CHANGELOG is missing a
  ``## [<version>]`` section, add the section and re-run the failed job.
- Do a ``tox -e build`` and extract the downloaded and built wheel zip and tgz files into
  temp directories and do a ``diff -r`` to make sure they have the same content.
  (Unfortunately the checksums do not match due to timestamps in the metadata
  so you need to compare all the files.)
- Once happy that the above comparison checks out, approve the releases to Pypi.org.


Errata
======

Development with astral uv package and project manager.
-------------------------------------------------------

We have experimental support for `astral uv <https://docs.astral.sh/uv/>`__. It provides an improved
developer experience over vanilla virtualenv/venv and pip by managing multiple python versions,
virtual environments and dependencies in a more efficient way. The ``uv run`` command automatically
syncs dependencies and python version before running the command, saving multiple steps when
working on multiple branches with different dependencies.

You can use uv sync to set up your environment and install dependencies and run python:

.. code-block:: bash

    uv sync --extra test    # checks deps, installs virtualenv and test dependencies as necessary
    uv run --extra test ... # runs command in the uv environment, syncs deps and python version first if necessary

To run tox uv use `tox uv <https://github.com/tox-dev/tox-uv>`__:

.. code-block:: bash

    uv tool install tox --with tox-uv # use uv to install
    tox --version # validate you are using the installed tox
    tox r -e py312 # will use uv
