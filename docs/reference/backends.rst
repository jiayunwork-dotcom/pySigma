Backends
========

The backend module provides base classes for converting Sigma rules into target query
languages.

Backend
-------

.. autoclass:: sigma.conversion.base.Backend
   :members:
   :undoc-members:
   :show-inheritance:

TextQueryBackend
----------------

.. autoclass:: sigma.conversion.base.TextQueryBackend
   :members:
   :undoc-members:
   :show-inheritance:

Field Export Plans
------------------

.. autoclass:: sigma.conversion.field_export.FieldExportPlan
   :members:
   :undoc-members:
   :show-inheritance:

.. autofunction:: sigma.conversion.field_export.validate_blocked_source_fields

ConversionState
---------------

.. autoclass:: sigma.conversion.state.ConversionState
   :members:
   :undoc-members:
   :show-inheritance:

DeferredQueryExpression
-----------------------

.. autoclass:: sigma.conversion.deferred.DeferredQueryExpression
   :members:
   :undoc-members:
   :show-inheritance:
