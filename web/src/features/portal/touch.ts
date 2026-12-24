/** For a page's outer element: on a phone, its buttons, tabs, selects and folds are at least 40px to touch. */
export const TOUCH =
  'max-md:[&_[data-slot=button]]:min-h-10 max-md:[&_[data-slot=button]]:min-w-10 max-md:[&_[data-slot=dropdown-menu-trigger]]:min-h-10 max-md:[&_[data-slot=dropdown-menu-trigger]]:min-w-10 max-md:[&_[data-slot=tabs-list]]:h-auto max-md:[&_[data-slot=tabs-trigger]]:min-h-10 max-md:[&_[data-slot=select-trigger]]:min-h-10 max-md:[&_summary]:flex max-md:[&_summary]:min-h-10 max-md:[&_summary]:items-center'
