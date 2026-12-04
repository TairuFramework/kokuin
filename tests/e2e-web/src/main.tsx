import { AppRegistry, type RootTag } from 'react-native'

import App from './App'

AppRegistry.registerComponent('App', () => App)

const root = document.getElementById('root')
if (root == null) throw new Error('Missing #root element')

AppRegistry.runApplication('App', {
  initialProps: {},
  rootTag: root as unknown as RootTag,
})
